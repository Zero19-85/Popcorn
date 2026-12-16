//! The bare-metal hardware inventory: a compact summary printed to the
//! framebuffer and serial right before `BOOT_COMPLETE`, so a real desktop
//! (no serial console) ends its boot with everything needed to write the
//! next drivers on screen: wall-clock time, CPU, cores/SMT/L3/V-Cache,
//! paging depth, RAM, the GOP mode, IOMMU / TPM / virtualization state and
//! every PCI function's IDs, GPUs, NVMe, USB and network controllers first.
//!
//! Everything here is read-only: it reports what boot found and probes
//! nothing new (no MSR or port touched that boot did not already use, apart
//! from the CPUID-gated `SYSCFG` read in `cpu::memory_encryption`; the
//! IOMMU fault logs are drained, which only consumes their entries). The
//! layout is sized from the console grid so it stays on one screen.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write;

use cherub_mm::{Bytes, MemoryStats};
use power_iommu::Firewall;
use seraph_frame::boot::{BootInfo, MediaKind};
use seraph_frame::iommu::{self, Fault};
use seraph_frame::{cpu, paging, pci, smp, svm};
use seraph_hal::fbcon::FbConsole;
use seraph_hal::inventory::{self as inv, BridgeProblem, Compact, DeviceKind};
use seraph_hal::pci::PciDevice;

use crate::attest::{self, TpmStatus};
use crate::platform::{self, WallSource};
use crate::{hv, kprintln, net, usb};

/// Heading line (`cargo xtask selftest usb` looks for it).
pub const HEADING: &str = "hardware inventory";
/// Lines of "other" PCI functions at most (the rest are counted).
const OTHER_LINES: usize = 4;
/// Highlighted devices listed at most (the rest are counted).
const HIGHLIGHTED: usize = 16;

/// Columns available (console grid, or a serial-friendly default).
fn columns(boot: &BootInfo) -> usize {
    boot.framebuffer().map_or(132, |fb| FbConsole::cols(&fb)).clamp(80, 200)
}

/// Print the inventory.
pub fn print(boot: &BootInfo) {
    let cols = columns(boot);
    let rule = "-".repeat(cols.saturating_sub(4).min(100));
    kprintln!();
    kprintln!("\x1b[96m== {} {}\x1b[0m", HEADING, &rule[..rule.len().saturating_sub(HEADING.len() + 4)]);
    kprintln!("  aetherion   v{} ({})", crate::VERSION, crate::COMMIT);
    time_line();
    cpu_lines();
    memory_line(boot);
    root_line();
    boot_line();
    security_lines();
    device_lines(cols);
    pci_lines(cols);
    kprintln!("\x1b[96m{}\x1b[0m", rule);
}

fn time_line() {
    let now = platform::utc_now();
    let source = match platform::wall_clock().map(|w| w.source) {
        Some(WallSource::Rtc(mode)) => alloc::format!("CMOS RTC, {}", mode),
        Some(WallSource::Fallback) | None => "\x1b[93mno usable RTC: fallback epoch\x1b[0m".into(),
    };
    kprintln!("  time        {} UTC ({})", now, source);
}

fn cpu_lines() {
    let (mut vendor, mut brand) = ([0u8; 12], [0u8; 48]);
    kprintln!("  cpu         {} | {}", cpu::vendor_string(&mut vendor), cpu::brand_string(&mut brand));
    let mut line = String::new();
    let madt = platform::firmware().madt.as_ref().map_or(0, |m| m.enabled_cpus().count());
    let _ = write!(line, "{}/{} online", smp::online_count(), madt.max(smp::cpu_count()));
    if let Some(t) = platform::topology() {
        let _ = write!(
            line,
            ", {} package(s), {} core(s) x {} thread(s){}",
            t.packages,
            t.cores,
            t.threads_per_core(),
            if t.threads_per_core() > 1 { " (SMT on)" } else { "" }
        );
        if !t.l3.is_empty() {
            let _ = write!(line, "; L3");
            for d in t.l3.iter().take(8) {
                let _ = write!(line, " {}{}", Bytes(d.size), if d.vcache { " V-Cache" } else { "" });
            }
            if t.l3.len() > 8 {
                let _ = write!(line, " +{}", t.l3.len() - 8);
            }
            let v = t.vcache_domains().count();
            let _ = write!(line, " ({} V-Cache domain(s))", v);
        }
        if t.hybrid {
            let _ = write!(line, "; hybrid cores");
        }
    }
    let levels = paging::current_mode().levels();
    let _ = write!(line, "; {}-level paging{}", levels, if levels == 5 { " (LA57)" } else { "" });
    kprintln!("  cores       {}", line);
}

fn memory_line(boot: &BootInfo) {
    let stats = MemoryStats::from_map(boot.memory_map());
    let display = match boot.framebuffer() {
        Some(fb) => alloc::format!(
            "GOP {}x{} {} stride {} px, console {}x{} cells at {}x",
            fb.width(),
            fb.height(),
            inv::pixel_format_name(fb.format()),
            fb.stride(),
            FbConsole::cols(&fb),
            FbConsole::rows(&fb),
            FbConsole::scale(&fb)
        ),
        None => "no usable GOP framebuffer (serial only)".into(),
    };
    kprintln!("  memory      {} usable RAM (top {:#x}); {}", Bytes(stats.usable), stats.top_of_ram, display);
}

/// Where the root volume came from (a RAM root from a boot module is
/// volatile: say so).
fn root_line() {
    let data = crate::data::describe().map_or(String::new(), |d| alloc::format!("; {d}"));
    match crate::storage::root_source() {
        Some(src) => kprintln!("  root        AetherionFS on {}{}", src, data),
        None => kprintln!("  root        \x1b[93mno AetherionFS volume (no /sbin/init)\x1b[0m{}", data),
    }
}

/// What Limine booted from. A USB boot names the disk identified by its
/// GPT disk and partition GUIDs (never by position) and counts the other
/// USB disks, which nothing writes.
fn boot_line() {
    let Some(m) = usb::boot_medium() else {
        kprintln!("  boot        \x1b[93mmedium not reported by the bootloader\x1b[0m");
        return;
    };
    let disks = usb::disks();
    let others = disks.iter().filter(|d| !d.boot).count();
    let guid = seraph_hal::gpt::Guid(m.gpt_disk);
    let line = match usb::boot_search() {
        Some(usb::BootSearch::Found(_)) => match usb::boot_disk() {
            Some(d) => {
                let part = d.boot_partition();
                alloc::format!(
                    "USB {} port {} \"{}\" {}, GPT {}, partition {} ({}) found by GUID; {}; {} other USB disk(s) never written",
                    d.ctrl,
                    d.topo,
                    d.info.model(),
                    Bytes(d.info.bytes()),
                    guid,
                    part.map_or(0, |p| p.index),
                    part.map_or("?", |p| p.kind()),
                    match (usb::logs(), usb::data_part()) {
                        (Some(l), None) => alloc::format!("writes: SOVLOGS #{} records only", l.plan.index),
                        (Some(l), Some(d)) =>
                            alloc::format!("writes: SOVLOGS #{} records + SOVDATA #{} only", l.plan.index, d.plan.index),
                        (None, Some(d)) => alloc::format!("writes: SOVDATA #{} only", d.plan.index),
                        (None, None) => String::from("read-only"),
                    },
                    others
                )
            }
            None => alloc::format!("USB disk GPT {}", guid),
        },
        Some(usb::BootSearch::Ambiguous(n)) => {
            alloc::format!("\x1b[93m{} USB disks carry GPT {} (cloned?): none is the boot disk\x1b[0m", n, guid)
        }
        Some(usb::BootSearch::PartitionMissing(_)) => {
            alloc::format!("\x1b[93ma USB disk carries GPT {} without the boot partition: not used\x1b[0m", guid)
        }
        _ => match m.kind {
            MediaKind::Generic => alloc::format!(
                "disk GPT {} partition {} (not a USB disk){}",
                guid,
                m.partition,
                if disks.is_empty() {
                    String::new()
                } else {
                    alloc::format!("; {} USB disk(s) never written", disks.len())
                }
            ),
            other => alloc::format!("{} medium", other.name()),
        },
    };
    kprintln!("  boot        {}", line);
}

/// Fault detail lines at most (the rest are counted).
const FAULT_LINES: usize = 2;

/// Blocked DMA since boot, only when there was any. Nothing else drains the
/// fault logs in a normal boot, so this is where a bare-metal fault shows.
/// A fault on an IVRS IVMD block declared for its device (firmware asked for
/// that memory to stay reachable; Aetherion keeps default deny and applies
/// none) is flagged `IVMD-covered`: the evidence that an identity map would
/// be needed (issue #26).
fn fault_lines() {
    let faults = iommu::drain_faults();
    let total = iommu::faults_seen();
    if total == 0 {
        return;
    }
    let units = iommu::units();
    let ivmd = |f: &Fault| {
        let amd = units.get(f.unit).is_some_and(|u| u.kind == iommu::Kind::AmdVi);
        let ivrs = platform::firmware().ivrs.as_ref();
        amd && f.segment == 0 && ivrs.and_then(|i| i.ivmd_for(f.source, f.address)).is_some()
    };
    let covered = faults.iter().filter(|f| ivmd(f)).count();
    let mut line = alloc::format!("\x1b[93m{} blocked since boot\x1b[0m", total);
    if total > faults.len() as u64 {
        let _ = write!(line, " ({} drained earlier)", total - faults.len() as u64);
    }
    if covered > 0 {
        let _ = write!(line, ", \x1b[91m{} IVMD-covered\x1b[0m", covered);
    }
    kprintln!("  dma faults  {}", line);
    // IVMD-covered faults first: they are the ones that decide #26.
    let mut shown: Vec<&Fault> = faults.iter().filter(|f| ivmd(f)).collect();
    shown.extend(faults.iter().filter(|f| !ivmd(f)));
    for f in shown.iter().take(FAULT_LINES) {
        let kind = units.get(f.unit).map_or(iommu::Kind::AmdVi, |u| u.kind);
        let src = pci::PciAddress::new(
            f.segment,
            (f.source >> 8) as u8,
            ((f.source >> 3) & 0x1f) as u8,
            (f.source & 7) as u8,
        );
        kprintln!(
            "              {} {} {:#x}: {}{}",
            src.map_or_else(|| alloc::format!("{:#06x}", f.source), |a| alloc::format!("{}", a)),
            if f.write { "write" } else { "read" },
            f.address,
            power_iommu::describe(kind, f.reason),
            if ivmd(f) { " \x1b[91mIVMD-covered\x1b[0m" } else { "" }
        );
    }
    if shown.len() > FAULT_LINES {
        kprintln!("              (+{} more)", shown.len() - FAULT_LINES);
    }
}

/// `, interrupts remapped` when an IOMMU remaps MSIs (AMD-Vi).
fn remap_note() -> &'static str {
    if seraph_frame::iommu::remap_stats().units > 0 { ", interrupts remapped" } else { "" }
}

fn security_lines() {
    let iommu = match platform::firewall() {
        Firewall::Unavailable => "\x1b[91munavailable\x1b[0m (no DMAR/IVRS: no device may master the bus)".into(),
        f @ Firewall::Enforcing { .. } => alloc::format!("\x1b[92m{}\x1b[0m{}", f, remap_note()),
        f => alloc::format!("\x1b[93m{}\x1b[0m{}", f, remap_note()),
    };
    let tpm = match attest::tpm_status() {
        TpmStatus::Active(i) => alloc::format!("\x1b[92mTPM 2.0 ({:?}) active\x1b[0m, PCRs mirrored", i),
        TpmStatus::Absent => "no TPM 2.0 table (software PCR bank)".into(),
        TpmStatus::Unusable(seraph_frame::tpm::TpmProbeError::Unsupported(m)) => alloc::format!(
            "\x1b[93mTPM 2.0 present, start method {} (fTPM/PTT via ACPI) not driven\x1b[0m; software PCR bank",
            m
        ),
        TpmStatus::Unusable(e) => alloc::format!("\x1b[93mTPM 2.0 present but unusable ({:?})\x1b[0m", e),
        TpmStatus::Failed(i) => alloc::format!("\x1b[91mTPM 2.0 ({:?}) failed TPM2_Startup\x1b[0m", i),
        TpmStatus::Unknown => "not probed".into(),
    };
    kprintln!("  iommu       {}", iommu);
    fault_lines();
    kprintln!("  tpm         {}", tpm);

    let mut virt = String::new();
    let hw = hv::hardware();
    let caps = svm::detect();
    if caps.svm {
        let state = match hw.and_then(|h| h.svm) {
            Some(_) => "\x1b[92menabled\x1b[0m",
            None if caps.disabled => "\x1b[93mdisabled by firmware (SVMDIS)\x1b[0m",
            None if !caps.npt => "no nested paging",
            None => "not enabled",
        };
        let _ = write!(virt, "AMD-V (SVM) rev {}, {} ASIDs, NPT {}: {}", caps.revision, caps.asids, caps.npt, state);
    } else {
        let vmx = hw.map(|h| h.vmx).unwrap_or_default();
        if vmx.vmx {
            let _ =
                write!(virt, "Intel VT-x{} (detection only)", if vmx.allowed { "" } else { " locked off by firmware" });
        } else {
            let _ = write!(virt, "no hardware virtualization");
        }
    }
    let me = cpu::memory_encryption();
    if me.sme || me.sev {
        let _ = write!(
            virt,
            "; SME {}{}; SEV{}{} {} guests; SEV-SNP {}",
            if me.sme { "supported" } else { "no" },
            if me.sme_enabled { " (on)" } else { "" },
            if me.sev_es { "/SEV-ES" } else { "" },
            if me.sev { "" } else { " none," },
            me.max_guests,
            match (me.sev_snp, me.snp_enabled) {
                (true, true) => "\x1b[92msupported, enabled in firmware (RMP)\x1b[0m",
                (true, false) => "supported, off in firmware",
                _ => "not supported",
            }
        );
    } else {
        let _ = write!(virt, "; no AMD memory encryption");
    }
    let c = cpu::confidential();
    if c.sev || c.tdx {
        let _ = write!(
            virt,
            "; running as a confidential guest ({})",
            if c.sev_snp {
                "SEV-SNP"
            } else if c.tdx {
                "TDX"
            } else {
                "SEV"
            }
        );
    }
    kprintln!("  virt        {}", virt);
}

/// Bound drivers: USB input devices, every attached NIC with its MAC and
/// live link (an RTL8125 adds one line: what its bring-up found and did,
/// interrupts and counters, cut to the screen width).
fn device_lines(cols: usize) {
    for c in usb::summaries() {
        let hid: Vec<alloc::string::String> = c
            .devices
            .iter()
            .filter(|d| d.keyboards + d.mice > 0)
            .map(|d| {
                alloc::format!(
                    "{} {:04x}:{:04x}{}",
                    d.kind(),
                    d.vendor,
                    d.product,
                    d.name.as_ref().map_or(alloc::string::String::new(), |n| alloc::format!(" \"{}\"", n))
                )
            })
            .collect();
        let hubs = c.devices.iter().filter(|d| d.hub).count();
        let disks = c.devices.iter().filter(|d| d.disk.is_some()).count();
        let others = c.devices.len() - hid.len() - hubs - disks;
        let behind = c.devices.iter().filter(|d| d.depth > 0).count();
        let mut extra = alloc::string::String::new();
        if hubs > 0 {
            extra.push_str(&alloc::format!(" ({} hub(s), {} device(s) behind them)", hubs, behind));
        }
        if disks > 0 {
            extra.push_str(&alloc::format!(" (+{} disk(s), read-only)", disks));
        }
        if others > 0 {
            extra.push_str(&alloc::format!(" (+{} other)", others));
        }
        kprintln!(
            "  usb         {}: {}{}",
            c.addr,
            if hid.is_empty() { alloc::string::String::from("no HID device") } else { hid.join(", ") },
            extra
        );
    }
    let nics = net::summaries();
    if nics.is_empty() {
        kprintln!("  ethernet    no NIC attached");
    }
    for n in &nics {
        let m = n.mac;
        let link = if n.link.up {
            alloc::format!("\x1b[92m{}\x1b[0m", n.link)
        } else {
            alloc::format!("\x1b[93m{}\x1b[0m", n.link)
        };
        kprintln!(
            "  ethernet    {} {}{}{} {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}, {}",
            n.addr,
            n.kind,
            if n.chip.is_some() { " " } else { "" },
            n.chip.unwrap_or(""),
            m[0],
            m[1],
            m[2],
            m[3],
            m[4],
            m[5],
            link
        );
        if let Some(d) = &n.diag {
            // "              " is 14 columns.
            let mut text = alloc::format!("{}", d);
            let room = cols.saturating_sub(15).max(20);
            if text.len() > room {
                text.truncate(room - 3);
                text.push_str("...");
            }
            kprintln!("              {}", text);
        }
    }
}

fn pci_lines(cols: usize) {
    let devices = platform::devices();
    if devices.is_empty() {
        kprintln!("  pci         no functions (no ECAM?)");
        return;
    }
    let count = |k: DeviceKind| devices.iter().filter(|d| DeviceKind::of(d.class, d.subclass) == k).count();
    kprintln!(
        "  pci         {} function(s): {} GPU, {} NVMe, {} USB, {} network, {} other",
        devices.len(),
        count(DeviceKind::Gpu),
        count(DeviceKind::Nvme),
        count(DeviceKind::Usb),
        count(DeviceKind::Network),
        count(DeviceKind::Other),
    );
    let mut wanted: Vec<&PciDevice> =
        devices.iter().filter(|d| DeviceKind::of(d.class, d.subclass) != DeviceKind::Other).collect();
    wanted.sort_by_key(|d| (DeviceKind::of(d.class, d.subclass), d.addr));
    for d in wanted.iter().take(HIGHLIGHTED) {
        let kind = DeviceKind::of(d.class, d.subclass);
        let colour = match kind {
            DeviceKind::Gpu => "\x1b[92m",
            DeviceKind::Nvme => "\x1b[96m",
            DeviceKind::Usb => "\x1b[95m",
            _ => "\x1b[93m",
        };
        kprintln!(
            "    {}{:<5}\x1b[0m {} {} {}{}",
            colour,
            kind.label(),
            Compact(d),
            inv::vendor_name(d.vendor).unwrap_or("vendor?"),
            inv::subtype(d),
            if d.bus_master { " bus-master" } else { "" },
        );
    }
    if wanted.len() > HIGHLIGHTED {
        kprintln!("    ... {} more", wanted.len() - HIGHLIGHTED);
    }
    let others: Vec<&PciDevice> =
        devices.iter().filter(|d| DeviceKind::of(d.class, d.subclass) == DeviceKind::Other).collect();
    // "    other " is 10 columns.
    let per = inv::per_line(cols, 10, inv::COMPACT_WIDTH, 2);
    for (i, chunk) in others.chunks(per).take(OTHER_LINES).enumerate() {
        let mut line = String::new();
        for d in chunk {
            let _ = write!(line, "{}  ", Compact(d));
        }
        kprintln!("    {:<5} {}", if i == 0 { "other" } else { "" }, line.trim_end());
    }
    let shown = (per * OTHER_LINES).min(others.len());
    if others.len() > shown {
        kprintln!("          ... {} more (full list above under 'pci')", others.len() - shown);
    }
    bridge_line(devices);
}

/// PCI-to-PCI bridges whose buses are unassigned or outside ECAM (their
/// devices cannot be seen).
fn bridge_line(devices: &[PciDevice]) {
    let windows = pci::segments();
    let mut bad = Vec::new();
    for d in devices.iter().filter(|d| d.header_type == 1) {
        let Some(v) = pci::read32(d.addr, 0x18) else { continue };
        let (secondary, subordinate) = ((v >> 8) as u8, (v >> 16) as u8);
        let mine: Vec<(u8, u8)> = windows.iter().filter(|w| w.0 == d.addr.segment()).map(|&(_, s, e)| (s, e)).collect();
        if let Some(p) = inv::check_bridge(secondary, subordinate, &mine) {
            bad.push((d.addr, p, secondary, subordinate));
        }
    }
    if bad.is_empty() {
        return;
    }
    let mut line = String::new();
    for (addr, p, sec, sub) in bad.iter().take(4) {
        let why = match p {
            BridgeProblem::Unassigned => "unassigned",
            BridgeProblem::OutsideEcam => "outside ECAM",
        };
        let _ = write!(
            line,
            " {:02x}:{:02x}.{} buses {:#04x}-{:#04x} {};",
            addr.bus(),
            addr.device(),
            addr.function(),
            sec,
            sub,
            why
        );
    }
    kprintln!(
        "  bridges     \x1b[93m{} bridge(s) hide devices:{}\x1b[0m{}",
        bad.len(),
        line.trim_end_matches(';'),
        if bad.len() > 4 { " ..." } else { "" }
    );
}
