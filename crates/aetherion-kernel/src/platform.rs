//! Platform bring-up: ACPI discovery, local APIC (x2APIC, or the xAPIC MMIO
//! fallback) + timer calibration, the CMOS
//! wall clock, SMP and CPU/cache topology. Mechanism lives in seraph-frame;
//! this module only decides what to do with it and reports.
//!
//! Real firmware is reported, never trusted to be tidy: unknown ACPI
//! structures, IVMD regions and truncated tables are logged; a board without
//! a PM timer is calibrated against the HPET; a dead or absent CMOS clock
//! falls back to a fixed epoch.

use alloc::vec::Vec;
use core::fmt::Write;

use cherub_mm::Bytes;
use power_iommu::Firewall;
use seraph_frame::apic::{self, Divide};
use seraph_frame::pmtimer::PmTimer;
use seraph_frame::sync::{InitOnce, SpinLock};
use seraph_frame::{acpi, cpu, ioapic, pci, rtc, smp, user};
use seraph_hal::acpi::{self as tables, Dmar, EcamWindow, Fadt, Hpet, IvmdScope, Ivrs, Madt, Sig};
use seraph_hal::hpet::Hpet as HpetClock;
use seraph_hal::pci::{self as pcidev, PciDevice};
use seraph_hal::rtc::{self as wall, DateTime, RtcMode};
use seraph_hal::time::{self, Calibration, RefClock};
use seraph_hal::topology::{self, CpuTopology, Regs, SystemTopology};

use crate::{kprint, kprintln};

/// Periodic LAPIC timer rate on every CPU.
pub const TICK_HZ: u64 = 100;
const TICK_DIVIDE: Divide = Divide::By16;

/// Parsed firmware tables.
#[derive(Debug, Default)]
pub struct Firmware {
    /// MADT.
    pub madt: Option<Madt>,
    /// ECAM windows.
    pub mcfg: Vec<EcamWindow>,
    /// Intel VT-d.
    pub dmar: Option<Dmar>,
    /// AMD-Vi.
    pub ivrs: Option<Ivrs>,
    /// FADT.
    pub fadt: Option<Fadt>,
    /// HPET.
    pub hpet: Option<Hpet>,
}

static FIRMWARE: InitOnce<Firmware> =
    InitOnce::new(Firmware { madt: None, mcfg: Vec::new(), dmar: None, ivrs: None, fadt: None, hpet: None });
static CLOCK: InitOnce<Option<Calibration>> = InitOnce::new(None);
static TICK_COUNT: InitOnce<u32> = InitOnce::new(0);
static RAW_TOPOLOGY: SpinLock<Vec<CpuTopology>> = SpinLock::new(Vec::new());
static TOPOLOGY: InitOnce<Option<SystemTopology>> = InitOnce::new(None);
static CPU_RECORDS: InitOnce<Vec<CpuTopology>> = InitOnce::new(Vec::new());
static FIREWALL: InitOnce<Firewall> = InitOnce::new(Firewall::Unavailable);
static DEVICES: InitOnce<Vec<PciDevice>> = InitOnce::new(Vec::new());

/// DMA firewall state.
#[cfg_attr(not(feature = "selftest"), allow(dead_code))] // read by later phases + self-tests
pub fn firewall() -> Firewall {
    FIREWALL.get().copied().unwrap_or(Firewall::Unavailable)
}

/// PCI functions found at boot.
#[cfg_attr(not(feature = "selftest"), allow(dead_code))] // read by later phases + self-tests
pub fn devices() -> &'static [PciDevice] {
    DEVICES.get().map_or(&[], Vec::as_slice)
}

/// Parsed firmware tables (empty before [`init_acpi`]).
pub fn firmware() -> &'static Firmware {
    FIRMWARE.get().unwrap_or_else(|| {
        static EMPTY: Firmware =
            Firmware { madt: None, mcfg: Vec::new(), dmar: None, ivrs: None, fadt: None, hpet: None };
        &EMPTY
    })
}

/// Clock calibration, once done.
pub fn clock() -> Option<Calibration> {
    CLOCK.get().copied().flatten()
}

/// Machine topology, once every CPU reported.
#[cfg_attr(not(feature = "selftest"), allow(dead_code))] // read by later phases + self-tests
pub fn topology() -> Option<&'static SystemTopology> {
    TOPOLOGY.get().and_then(Option::as_ref)
}

/// Every CPU's own topology record (caches as it reports them), by logical
/// index; empty until every CPU reported.
pub fn cpu_records() -> &'static [CpuTopology] {
    CPU_RECORDS.get().map_or(&[], Vec::as_slice)
}

/// Nanoseconds since an arbitrary point (TSC based; 0 before calibration).
pub fn now_ns() -> u64 {
    clock().map_or(0, |c| (u128::from(cpu::rdtsc()) * 1_000_000_000 / u128::from(c.tsc_hz.max(1))) as u64)
}

/// Wall clock used when the CMOS RTC is absent, unreadable or implausible:
/// 2026-01-01T00:00:00Z.
pub const FALLBACK_EPOCH_SECS: u64 = 1_767_225_600;

/// Where the wall clock came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WallSource {
    /// The CMOS RTC (read as UTC), in this mode.
    Rtc(RtcMode),
    /// No usable RTC: [`FALLBACK_EPOCH_SECS`] at the time it was read.
    Fallback,
}

/// The wall clock: `unix_secs` was true at `now_ns() == at_ns`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WallClock {
    /// Seconds since 1970 at `at_ns`.
    pub unix_secs: u64,
    /// [`now_ns`] when it was read.
    pub at_ns: u64,
    /// Source.
    pub source: WallSource,
}

static WALL: InitOnce<Option<WallClock>> = InitOnce::new(None);

/// The wall clock read at boot, if [`init_rtc`] ran.
pub fn wall_clock() -> Option<WallClock> {
    WALL.get().copied().flatten()
}

/// Nanoseconds since 1970-01-01T00:00:00Z (the fallback epoch before
/// [`init_rtc`] or without an RTC).
pub fn realtime_ns() -> u64 {
    let now = now_ns();
    match wall_clock() {
        Some(w) => w.unix_secs * 1_000_000_000 + now.saturating_sub(w.at_ns),
        None => FALLBACK_EPOCH_SECS * 1_000_000_000 + now,
    }
}

/// Current UTC date and time.
pub fn utc_now() -> DateTime {
    DateTime::from_unix(realtime_ns() / 1_000_000_000)
}

/// Read the CMOS RTC once (after calibration, so its age can be tracked
/// with the TSC). Policy: the FADT may say there is no CMOS clock; the
/// century register is used only if firmware names one; a date before
/// [`FALLBACK_EPOCH_SECS`] means a dead CMOS battery or an unset clock.
pub fn init_rtc() {
    let fadt = firmware().fadt;
    let fallback = |why: &str| {
        kprintln!("  rtc         \x1b[93m{}; wall clock starts at 2026-01-01 00:00:00 UTC\x1b[0m", why);
        WALL.init(|w| {
            *w = Some(WallClock { unix_secs: FALLBACK_EPOCH_SECS, at_ns: now_ns(), source: WallSource::Fallback })
        });
    };
    if fadt.is_some_and(|f| f.rtc_absent()) {
        return fallback("FADT: no CMOS RTC");
    }
    let century = fadt.and_then(|f| f.century_register());
    let raw = match rtc::read(century) {
        Ok(r) => r,
        Err(rtc::RtcError::BadCenturyRegister(c)) => match rtc::read(None) {
            Ok(r) => {
                kprintln!("  rtc         FADT century register {:#x} is not CMOS RAM; ignored", c);
                r
            }
            Err(e) => return fallback(&alloc::format!("CMOS RTC unreadable ({:?})", e)),
        },
        Err(e) => return fallback(&alloc::format!("CMOS RTC unreadable ({:?})", e)),
    };
    let at_ns = now_ns();
    let mode = RtcMode::from_status_b(raw.status_b);
    let dt = match wall::decode(&raw) {
        Ok(dt) => dt,
        Err(e) => return fallback(&alloc::format!("CMOS RTC holds no valid date ({:?}, raw {:02x?})", e, raw)),
    };
    let unix_secs = dt.unix_seconds();
    if unix_secs < FALLBACK_EPOCH_SECS {
        return fallback(&alloc::format!("CMOS RTC reads {} (unset clock or flat CMOS battery?)", dt));
    }
    WALL.init(|w| *w = Some(WallClock { unix_secs, at_ns, source: WallSource::Rtc(mode) }));
    kprintln!(
        "  rtc         {} UTC (CMOS RTC, {}{})",
        dt,
        mode,
        match century {
            Some(c) => alloc::format!(", century register {:#x}", c),
            None => alloc::string::String::new(),
        }
    );
}

fn frame_cpuid(leaf: u32, sub: u32) -> Regs {
    let r = cpu::cpuid(leaf, sub);
    Regs { eax: r.eax, ebx: r.ebx, ecx: r.ecx, edx: r.edx }
}

/// Walk + parse ACPI; report.
pub fn init_acpi() {
    let t = match acpi::tables() {
        Ok(t) => t,
        Err(e) => {
            kprintln!("  acpi        \x1b[91munavailable ({:?})\x1b[0m", e);
            return;
        }
    };
    let mut line = crate::console::LineBuf::new();
    let _ = write!(
        line,
        "  acpi        RSDP {:#x} rev {}, OEM '{}', {} tables:",
        t.rsdp,
        t.revision,
        core::str::from_utf8(&t.oem).unwrap_or("?").trim(),
        t.tables.len()
    );
    for table in &t.tables {
        let _ = write!(line, " {}", Sig(table.signature()));
    }
    if t.rejected > 0 {
        let _ = write!(line, " ({} rejected)", t.rejected);
    }
    let _ = writeln!(line);
    line.flush();

    let parse = |sig: &[u8; 4]| t.find(sig).map(|tbl| tbl.bytes());
    let fw = Firmware {
        madt: parse(b"APIC").and_then(|b| tables::parse_madt(b).ok()),
        mcfg: parse(b"MCFG").and_then(|b| tables::parse_mcfg(b).ok()).unwrap_or_default(),
        dmar: parse(b"DMAR").and_then(|b| tables::parse_dmar(b).ok()),
        ivrs: parse(b"IVRS").and_then(|b| tables::parse_ivrs(b).ok()),
        fadt: parse(b"FACP").and_then(|b| tables::parse_fadt(b).ok()),
        hpet: parse(b"HPET").and_then(|b| tables::parse_hpet(b).ok()),
    };
    if let Some(m) = &fw.madt {
        kprintln!(
            "  madt        {} CPUs ({} enabled, {} x2APIC entries), {} I/O APIC(s), {} overrides, {} NMI{}",
            m.cpus.len(),
            m.enabled_cpus().count(),
            m.cpus.iter().filter(|c| c.x2apic_entry).count(),
            m.ioapics.len(),
            m.overrides.len(),
            m.nmis.len(),
            if m.pcat_compat { ", PCAT_COMPAT (8259 masked)" } else { "" }
        );
    }
    for w in &fw.mcfg {
        kprintln!(
            "  mcfg        ECAM segment {} buses {:#04x}-{:#04x} at {:#x} ({})",
            w.segment,
            w.bus_start,
            w.bus_end,
            w.base,
            Bytes(w.len())
        );
    }
    if let Some(d) = &fw.dmar {
        kprintln!(
            "  dmar        Intel VT-d: {} unit(s), HAW {} bits, {} RMRR(s){}",
            d.units.len(),
            d.host_address_width,
            d.rmrrs.len(),
            if d.interrupt_remapping { ", IR capable" } else { "" }
        );
        for u in &d.units {
            kprintln!(
                "              DRHD {:#x} segment {}{}, {} scope(s)",
                u.register_base,
                u.segment,
                if u.include_all { " INCLUDE_PCI_ALL" } else { "" },
                u.scopes.len()
            );
        }
    }
    if let Some(v) = &fw.ivrs {
        kprintln!(
            "  ivrs        AMD-Vi: {} IOMMU(s), {} IVMD region(s){}{}",
            v.units.len(),
            v.memory.len(),
            if v.unknown_blocks > 0 {
                alloc::format!(", {} unknown block(s) skipped", v.unknown_blocks)
            } else {
                "".into()
            },
            if v.truncated { ", \x1b[93mtable truncated (kept what parsed)\x1b[0m" } else { "" }
        );
        for u in &v.units {
            kprintln!(
                "              IVHD {:#x} type {:#x} at {:02x}:{:02x}.{} segment {}, {}{}{}{}",
                u.base,
                u.block_type,
                u.device_id >> 8,
                (u.device_id >> 3) & 0x1f,
                u.device_id & 7,
                u.segment,
                if u.all_devices { "all devices".into() } else { alloc::format!("{} device range(s)", u.ranges.len()) },
                if u.acpi_devices > 0 { alloc::format!(", {} ACPI device(s)", u.acpi_devices) } else { "".into() },
                if u.unknown_entries > 0 {
                    alloc::format!(", {} unknown entr(ies)", u.unknown_entries)
                } else {
                    "".into()
                },
                if u.truncated { ", \x1b[93mentries truncated\x1b[0m" } else { "" }
            );
        }
        // IVMD unity/exclusion ranges are reported, not applied: every
        // device stays in default deny until a driver attaches it.
        for m in v.memory.iter().take(8) {
            kprintln!(
                "              IVMD {:#x}+{:#x} {} {}{}{} (default deny kept)",
                m.start,
                m.length,
                match m.scope {
                    IvmdScope::All => "all devices".into(),
                    IvmdScope::Device(id) =>
                        alloc::format!("device {:02x}:{:02x}.{}", id >> 8, (id >> 3) & 0x1f, id & 7),
                    IvmdScope::Range(r) => alloc::format!("devices {:#06x}..={:#06x}", r.start, r.end),
                },
                if m.unity() { "unity" } else { "" },
                if m.exclusion() { " exclusion" } else { "" },
                match (m.flags >> 1) & 3 {
                    0 => "",
                    1 => " r-",
                    2 => " -w",
                    _ => " rw",
                },
            );
        }
        if v.memory.len() > 8 {
            kprintln!("              ... {} more IVMD region(s)", v.memory.len() - 8);
        }
    }
    if let Some(f) = &fw.fadt {
        let extra = alloc::format!(
            "{}{}{}",
            if f.hw_reduced { ", HW-reduced ACPI" } else { "" },
            match f.century_register() {
                Some(c) => alloc::format!(", RTC century register {:#x}", c),
                None => "".into(),
            },
            if f.rtc_absent() { ", no CMOS RTC" } else { "" }
        );
        match f.pm_timer {
            Some(p) => {
                kprintln!(
                    "  fadt        PM timer port {:#x} ({}-bit){}",
                    p.port,
                    if p.width32 { 32 } else { 24 },
                    extra
                )
            }
            None => kprintln!("  fadt        no PM timer{}", extra),
        }
    }
    if let Some(h) = &fw.hpet {
        kprintln!("  hpet        HPET {} at {:#x}", h.number, h.base);
    }
    FIRMWARE.init(|f| *f = fw);
}

/// Default-deny DMA translation on every IOMMU firmware describes.
pub fn init_iommu() {
    let (state, units) = power_iommu::init();
    match state {
        Firewall::Unavailable => {
            kprintln!("  iommu       IOMMU: unavailable (no DMAR/IVRS); bus mastering stays off for every device")
        }
        _ => kprintln!("  iommu       IOMMU: {}", state),
    }
    for u in &units {
        kprintln!(
            "              unit {:#x} segment {}{}: {}{}",
            u.base,
            u.segment,
            if u.covers_all { " (all devices)" } else { "" },
            if u.enforcing { "\x1b[92menforcing\x1b[0m" } else { "\x1b[91mfailed\x1b[0m" },
            match u.error {
                Some(e) => alloc::format!(" ({:?})", e),
                None if u.kind == seraph_frame::iommu::Kind::IntelVtd => {
                    alloc::format!(
                        ", ver {}.{}, cap {:#x}, ecap {:#x}, {} invalidation",
                        (u.version >> 4) & 0xf,
                        u.version & 0xf,
                        u.cap,
                        u.ecap,
                        if u.queued_invalidation { "queued" } else { "register" }
                    )
                }
                None if u.interrupt_remap => alloc::format!(
                    ", efr {:#x}, interrupt remapping on (32-bit xAPIC entries; every other device's interrupts aborted)",
                    u.cap
                ),
                None => alloc::format!(", efr {:#x}, interrupt remapping off (no I/O APIC in the IVRS)", u.cap),
            }
        );
    }
    FIREWALL.init(|f| *f = state);
}

/// Map ECAM, switch off stray bus mastering, enumerate.
pub fn init_pci() {
    let report = pci::init();
    if report.windows == 0 {
        kprintln!("  pci         no ECAM ({} window(s) refused)", report.refused);
        return;
    }
    let devices = pcidev::enumerate();
    kprintln!(
        "  pci         {} ECAM window(s), {} function(s); bus mastering cleared on {} endpoint(s)",
        report.windows,
        devices.len(),
        report.bus_master_cleared
    );
    for d in &devices {
        kprintln!(
            "              {} {:04x}:{:04x} {:<13}{}{}{}",
            d.addr,
            d.vendor,
            d.device,
            pcidev::class_name(d.class, d.subclass),
            if d.msi.is_some() { " MSI" } else { "" },
            match d.msix {
                Some(n) => alloc::format!(" MSI-X({n})"),
                None => alloc::string::String::new(),
            },
            if d.bus_master { " \x1b[93mbus-master\x1b[0m" } else { "" }
        );
    }
    DEVICES.init(|v| *v = devices);
}

/// The local APIC on the BSP (x2APIC when CPUID offers it, otherwise the
/// xAPIC MMIO page), I/O APICs masked, timer calibrated, periodic tick
/// started, interrupts enabled.
pub fn init_apic() {
    let info = match apic::enable() {
        Ok(i) => i,
        Err(e) => {
            kprintln!("  lapic       \x1b[91munavailable ({:?}); no timers, no SMP\x1b[0m", e);
            return;
        }
    };
    match info.mode {
        apic::Mode::X2Apic => kprintln!(
            "  x2apic      BSP apic id {}, version {:#x} ({} LVT entries){}; legacy 8259 masked",
            info.id,
            info.version & 0xff,
            ((info.version >> 16) & 0xff) + 1,
            if info.was_x2apic { ", already x2APIC (bootloader)" } else { ", switched to x2APIC" }
        ),
        apic::Mode::XApic { base } => kprintln!(
            "  xapic       BSP apic id {}, version {:#x} ({} LVT entries); CPUID has no x2APIC: xAPIC MMIO page {:#x} (UC, frame-claimed); legacy 8259 masked",
            info.id,
            info.version & 0xff,
            ((info.version >> 16) & 0xff) + 1,
            base
        ),
    }
    if let Some(m) = &firmware().madt {
        for io in &m.ioapics {
            match ioapic::mask_all(u64::from(io.address)) {
                Ok(r) => kprintln!(
                    "  ioapic      id {} at {:#x}: {} pins all masked ({} were unmasked); no legacy IRQs",
                    io.id,
                    io.address,
                    r.pins,
                    r.were_unmasked
                ),
                Err(e) => kprintln!("  ioapic      id {} at {:#x}: \x1b[91m{:?}\x1b[0m", io.id, io.address, e),
            }
        }
    }

    let pm = firmware().fadt.and_then(|f| f.pm_timer).and_then(|p| PmTimer::probe(p.port, p.width32));
    // No (working) PM timer: HW-reduced ACPI or a board that dropped it.
    // The HPET is the reference then; its block is released after use.
    let hpet = match (&pm, &firmware().hpet) {
        (None, Some(_)) => match HpetClock::open() {
            Ok(h) => Some(h),
            Err(e) => {
                kprintln!("  timer       HPET unusable as reference: {:?}", e);
                None
            }
        },
        _ => None,
    };
    let reference: Option<&dyn RefClock> = match (&pm, &hpet) {
        (Some(p), _) => Some(p),
        (None, Some(h)) => Some(h),
        _ => None,
    };
    let Some(cal) = time::calibrate(reference) else {
        kprintln!("  timer       \x1b[91mcalibration failed (no CPUID clock, no PM timer, no HPET)\x1b[0m");
        return;
    };
    CLOCK.init(|c| *c = Some(cal));
    ophanim_agent::sched::start_accounting(cal.tsc_hz);
    let count = time::periodic_count(cal.lapic_hz, TICK_DIVIDE.value(), TICK_HZ).expect("tick count");
    TICK_COUNT.init(|c| *c = count);
    install_tick_handler();
    apic::timer_start(count, TICK_DIVIDE, true).expect("BSP timer");
    cpu::enable_interrupts();
    kprintln!(
        "  timer       {} timer {}.{} MHz, TSC {}.{} MHz via {}{}; {} Hz tick",
        info.mode.name(),
        cal.lapic_hz / 1_000_000,
        cal.lapic_hz / 100_000 % 10,
        cal.tsc_hz / 1_000_000,
        cal.tsc_hz / 100_000 % 10,
        cal.method,
        match (pm, &hpet) {
            (Some(p), _) =>
                alloc::format!(" (PM timer port {:#x}, {}-bit)", p.port(), if p.is_32bit() { 32 } else { 24 }),
            (None, Some(h)) => alloc::format!(
                " (HPET at {:#x}, {}.{} MHz, {}-bit)",
                h.base(),
                h.hz() / 1_000_000,
                h.hz() / 100_000 % 10,
                if h.is_64bit() { 64 } else { 32 }
            ),
            _ => alloc::string::String::new(),
        },
        TICK_HZ
    );
}

static RING3: SpinLock<Vec<(usize, user::UserFeatures)>> = SpinLock::new(Vec::new());

fn probe_ring3(_: usize) {
    RING3.lock().push((smp::cpu_index(), user::features()));
}

/// Check and report Ring-3 support (SYSCALL/SYSRET MSRs, SMEP, SMAP) on
/// every online CPU.
pub fn init_ring3() {
    for c in 0..smp::cpu_count() {
        let _ = smp::run_on(c, probe_ring3, 0);
    }
    let seen = core::mem::take(&mut *RING3.lock());
    let ready = seen.iter().filter(|(_, f)| f.syscall).count();
    let all = |pick: fn(&user::UserFeatures) -> bool| seen.iter().all(|(_, f)| pick(f));
    let on = |b: bool| if b { "\x1b[92mon\x1b[0m" } else { "\x1b[93moff\x1b[0m" };
    let bsp = seen.iter().find(|(c, _)| *c == 0).map(|(_, f)| *f).unwrap_or_default();
    kprintln!(
        "  ring 3      SYSCALL/SYSRET on {}/{} CPUs (STAR {:#x}, FMASK {:#x}); SMEP {}, SMAP {}, UMIP {}; RSP0 per CPU",
        ready,
        smp::cpu_count(),
        bsp.star,
        bsp.fmask,
        on(all(|f| f.smep)),
        on(all(|f| f.smap)),
        on(all(|f| f.umip)),
    );
    assert_eq!(ready, seen.len(), "SYSCALL not configured on every CPU");
}

fn probe_topology(_: usize) {
    let t = topology::probe(smp::cpu_index(), frame_cpuid);
    RAW_TOPOLOGY.lock().push(t);
}

/// The kernel's timer hook: wake sleeping threads whose deadline passed.
fn on_tick(_cpu: usize, _ticks: u64) {
    ophanim_agent::sched::tick(now_ns());
}

/// (Re)install the kernel's timer hook (self-tests replace it for a while).
pub fn install_tick_handler() {
    seraph_frame::irq::set_tick_handler(on_tick);
}

fn start_tick(_: usize) {
    if let Some(&count) = TICK_COUNT.get() {
        let _ = apic::timer_start(count, TICK_DIVIDE, true);
    }
}

/// Wake the APs, start their ticks, gather topology.
pub fn init_smp() {
    if apic::id().is_none() {
        return;
    }
    let report = match smp::start_aps() {
        Ok(r) => r,
        Err(e) => {
            kprintln!("  smp         \x1b[91m{:?}\x1b[0m; BSP only", e);
            finish_topology();
            return;
        }
    };
    let want = 1 + report.started;
    // Without a calibrated clock now_ns() stays 0: bound the wait by
    // iterations as well, so a missing AP can never hang the boot.
    let deadline = now_ns() + 5_000_000_000;
    let mut spins: u64 = 0;
    while smp::online_count() < want && now_ns() < deadline && (clock().is_some() || spins < 2_000_000_000) {
        core::hint::spin_loop();
        spins += 1;
    }
    let online = smp::online_count();
    for c in 1..smp::cpu_count() {
        let _ = smp::run_on(c, start_tick, 0);
    }
    kprintln!(
        "  smp         {}/{} CPUs online via Limine MP ({}); per-CPU GDT/TSS (IST1-3, RSP0) + GS base",
        online,
        report.reported,
        match apic::mode() {
            Some(apic::Mode::XApic { .. }) => "xAPIC MMIO, one shared UC page",
            _ if report.bootloader_x2apic => "x2APIC enabled by bootloader",
            _ => "x2APIC enabled per CPU",
        }
    );
    if online < want {
        kprintln!("              \x1b[91m{} AP(s) did not come online\x1b[0m", want - online);
    }
    finish_topology();
}

fn finish_topology() {
    for c in 0..smp::cpu_count() {
        let _ = smp::run_on(c, probe_topology, 0);
    }
    let mut raw = core::mem::take(&mut *RAW_TOPOLOGY.lock());
    raw.sort_by_key(|t| t.cpu);
    let t = topology::build(&raw);
    report_topology(&raw, &t);
    TOPOLOGY.init(|s| *s = Some(t));
    CPU_RECORDS.init(|s| *s = raw);
}

fn report_topology(raw: &[CpuTopology], t: &SystemTopology) {
    kprintln!(
        "  topology    {} CPU(s): {} package(s), {} core(s), {} thread(s)/core (CPUID {:?}){}",
        t.cpus.len(),
        t.packages,
        t.cores,
        t.threads_per_core(),
        raw.first().map(|r| r.source),
        if t.hybrid { ", hybrid" } else { "" }
    );
    for (level, domains) in [(2, &t.l2), (3, &t.l3)] {
        if domains.is_empty() {
            continue;
        }
        kprint!("              L{} {} domain(s):", level, domains.len());
        for d in domains {
            kprint!(" {} {:?}{}", Bytes(d.size), d.cpus, if d.vcache { " V-Cache" } else { "" });
        }
        kprintln!();
    }
    kprint!("              SMT siblings:");
    for c in t.cpus.iter().filter(|c| c.siblings.first().is_some_and(|&s| s > c.cpu)) {
        kprint!(" ({},{})", c.cpu, c.siblings.iter().map(|s| alloc::format!("{s}")).collect::<Vec<_>>().join(","));
    }
    if t.threads_per_core() <= 1 {
        kprint!(" none");
    }
    kprintln!();
    let vcache = t.vcache_domains().count();
    let core_types: Vec<_> = t.cpus.iter().map(|c| c.core_type).collect();
    kprintln!(
        "              3D V-Cache domains: {}; core types: {}",
        vcache,
        if core_types.iter().all(|&c| c == topology::CoreType::Unknown) {
            "homogeneous".into()
        } else {
            alloc::format!("{:?}", core_types)
        }
    );
}
