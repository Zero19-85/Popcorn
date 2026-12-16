//! Bare-metal bring-up self-test (`selftest-usb`): booted from the raw USB
//! image on QEMU's xHCI stick. Checks what a real desktop depends on and
//! a serial-less boot cannot show otherwise: the wall clock comes from the
//! CMOS RTC (and still agrees with it), the HPET counts at its advertised
//! rate against the calibrated TSC, the xHCI the image booted from is
//! enumerated, and the boot stick is told apart from a second, bootable
//! stick by its GPT GUIDs alone (issue #27a).
//!
//! Issue #27b: both sticks carry a `SOVLOGS` partition, and the root is the
//! Linux image in RAM. Only the boot disk's record files are ever written:
//! the write window is checked here against the GPT and the log volume's
//! own boot sector, writes to the GPT, the ESP, the log volume's FATs and
//! root directory are refused by the driver before any command, and `lxtest
//! logs` writes a record from Ring 3 through `/dev/aetherion-logs`. xtask
//! boots twice and then checks the images byte for byte: every changed
//! byte lies inside the boot stick's record files, the decoy stick and the
//! foreign NVMe drive are unchanged.
//!
//! Issue #27c-1: the boot stick also carries a `SOVDATA` partition holding
//! an AetherionFS volume, mounted as the persistent `/data`. Its write
//! window is exactly the partition (checked against the GPT here), blocks
//! just outside it and every metadata block are refused before any
//! command, and `lxtest data` counts the boots in `/data/boots`; xtask
//! mounts the volume on the host after both boots and reads 2.

use alloc::vec::Vec;

use cherub_cap::Rights;
use seraph_frame::boot::MediaKind;
use seraph_frame::{cpu, rtc};
use seraph_hal::gpt::{self, Guid};
use seraph_hal::hpet::Hpet;
use seraph_hal::rtc as wall;
use seraph_usb::UsbError;
use virtue_linux::ExitStatus;

use crate::platform::{self, WallSource};
use crate::{kprintln, linux, usb};

const ENV: &[&str] = &["HOME=/", "PATH=/bin:/sbin", "TERM=linux"];
/// Record files xtask's `--logs` image carries, and their size.
const RECORDS: usize = 8;
const RECORD_BYTES: u64 = 256 << 10;
/// The header `lxtest logs` writes at the start of `RECORD00.LOG`.
const HEADER: &[u8] = b"aetherion-log v1 boot ";

pub fn run() {
    rtc_clock();
    hpet_rate();
    xhci();
    boot_disk();
    logs();
    data();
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
        "selftest: boot disk found by GPT GUIDs: port {} (GPT {}, partition {} = ESP, FAT32 boot sector read), not the decoy on port {} (GPT {}) enumerated first; {} + {} blocks of {} B",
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

/// The boot disk's `SOVLOGS` partition: the write window is exactly its
/// record files' clusters (checked against the GPT and the log volume's
/// boot sector read here, not against the planner's numbers), the driver
/// refuses every block outside it before sending anything, and Ring 3
/// writes a record that reads back through the driver.
fn logs() {
    assert_eq!(usb::log_state(), Some(Ok(())), "selftest: no log partition served");
    let l = usb::logs().expect("selftest: no log partition");
    let boot = usb::boot_disk().expect("boot disk");
    assert_eq!(l.disk(), boot.info.id, "selftest: the write window is not the boot disk's");
    let g = boot.gpt.as_ref().expect("boot GPT");
    let esp = boot.boot_partition().expect("ESP");
    let part = g.partitions.iter().find(|p| p.index == l.plan.index).expect("selftest: SOVLOGS not in the GPT");
    assert_eq!(part.type_guid, gpt::types::MS_BASIC_DATA);
    assert_eq!((part.first_lba, part.last_lba), (l.plan.first_lba, l.plan.last_lba));
    let names: Vec<&str> = l.plan.files.iter().map(|f| f.name.as_str()).collect();
    assert_eq!(names.len(), RECORDS, "selftest: record files {:?}", names);
    for (i, f) in l.plan.files.iter().enumerate() {
        assert_eq!((f.name.as_str(), f.size), (alloc::format!("RECORD{:02}.LOG", i).as_str(), RECORD_BYTES));
    }

    // The log volume's geometry from its own boot sector.
    let bs = boot.info.block_size as usize;
    let mut sector = alloc::vec![0u8; bs];
    usb::read_disk(&boot, part.first_lba, &mut sector).expect("selftest: SOVLOGS boot sector");
    assert_eq!((&sector[82..90], &sector[71..78]), (&b"FAT32   "[..], &b"SOVLOGS"[..]));
    let le16 = |o: usize| u64::from(u16::from_le_bytes([sector[o], sector[o + 1]]));
    let le32 = |o: usize| u64::from(u32::from_le_bytes([sector[o], sector[o + 1], sector[o + 2], sector[o + 3]]));
    let (reserved, fats, fat_blocks) = (le16(14), u64::from(sector[16]), le32(36));
    let fat_lba = part.first_lba + reserved;
    let data_lba = fat_lba + fats * fat_blocks;
    assert_eq!(data_lba, l.plan.data_lba);
    let window = l.window_extents();
    let blocks: u64 = window.iter().map(|&(_, n)| n).sum();
    assert_eq!(blocks, RECORDS as u64 * RECORD_BYTES / bs as u64, "selftest: window != the record files");
    for &(lba, n) in window {
        let end = lba + n;
        assert!(lba >= g.header.first_usable && end <= g.header.last_usable + 1, "selftest: extent outside GPT");
        assert!(lba > data_lba, "selftest: extent {} reaches the FATs or the root directory", lba);
        assert!(end <= part.last_lba + 1, "selftest: extent past SOVLOGS");
        assert!(end <= esp.first_lba || lba > esp.last_lba, "selftest: extent inside the ESP");
    }

    // Every metadata block is refused by the driver, before any command.
    let last = window.last().map(|&(lba, n)| lba + n).expect("extents");
    let probes = [
        ("protective MBR", 0),
        ("primary GPT header", 1),
        ("GPT entries", g.header.entries_lba),
        ("ESP boot sector", esp.first_lba),
        ("ESP last block", esp.last_lba),
        ("SOVLOGS boot sector", part.first_lba),
        ("SOVLOGS FSInfo", part.first_lba + 1),
        ("SOVLOGS FAT 1", fat_lba),
        ("SOVLOGS FAT 2", fat_lba + fat_blocks),
        ("SOVLOGS root directory", data_lba),
        ("past the last record", last),
        ("backup GPT header", boot.info.blocks - 1),
    ];
    let (mut written, mut refused) = (u64::MAX, 0);
    for (i, &(what, lba)) in probes.iter().enumerate() {
        let (r, w, f) = usb::window_probe(lba);
        assert_eq!(r, Err(UsbError::NotWritable), "selftest: write to the {} (LBA {}) not refused", what, lba);
        if i == 0 {
            (written, refused) = (w, f);
        }
        assert_eq!((w, f), (written, refused + i as u64), "selftest: counters after the {} probe", what);
    }
    assert_eq!(written, 0, "selftest: blocks written before any log write");
    kprintln!(
        "selftest: SOVLOGS write window = {} record files, {} blocks in {} extent(s) from LBA {} (data area at {}, FATs at {}); {} writes to the GPT, ESP, FATs and root directory refused before any command",
        RECORDS,
        blocks,
        window.len(),
        window[0].0,
        data_lba,
        fat_lba,
        probes.len()
    );

    // Ring 3: a writer and a reader.
    let pid = linux::spawn("/bin/lxtest", &["lxtest", "logs"], ENV, Rights::READ | Rights::WRITE)
        .expect("selftest: spawn lxtest logs");
    assert_eq!(linux::wait(pid), Some(ExitStatus::Code(0)), "selftest: lxtest logs failed");
    let pid = linux::spawn("/bin/lxtest", &["lxtest", "logs", "ro"], ENV, Rights::READ)
        .expect("selftest: spawn lxtest logs ro");
    assert_eq!(linux::wait(pid), Some(ExitStatus::Code(0)), "selftest: lxtest logs ro failed");
    crate::selftest::wait_threads_gone();

    // The record through the driver, from the disk.
    let mut head = [0u8; 64];
    usb::log_read(0, 0, &mut head).expect("selftest: read RECORD00.LOG");
    let line = head.split(|&b| b == b'\n').next().unwrap_or(&[]);
    assert!(line.starts_with(HEADER), "selftest: RECORD00.LOG starts {:?}", line);
    let (r, w, f) = usb::window_probe(0);
    assert_eq!(r, Err(UsbError::NotWritable));
    assert!(w > 0, "selftest: lxtest logs wrote nothing");
    kprintln!(
        "selftest: SOVLOGS RECORD00.LOG reads back \"{}\" through the driver; {} blocks written, all inside the window; {} writes outside it refused",
        core::str::from_utf8(line).unwrap_or("?"),
        w,
        f
    );
}

/// The boot disk's `SOVDATA` partition: the second write window is exactly
/// the partition's whole 4 KiB blocks (against the GPT read here), the
/// driver refuses the blocks on either side of it and the disk's metadata
/// before anything is sent, the volume is mounted as `/data`, and Ring 3
/// counts the boots there (a reader may only read).
fn data() {
    assert_eq!(usb::data_state(), Some(Ok(())), "selftest: no data partition served");
    assert!(crate::data::locked(), "selftest: the encrypted /data is not locked at boot");
    let d = usb::data_part().expect("selftest: no data partition");
    let boot = usb::boot_disk().expect("boot disk");
    assert_eq!(d.disk(), boot.info.id, "selftest: the data window is not the boot disk's");
    let g = boot.gpt.as_ref().expect("boot GPT");
    let esp = boot.boot_partition().expect("ESP");
    let part = g.partitions.iter().find(|p| p.index == d.plan.index).expect("selftest: SOVDATA not in the GPT");
    assert_eq!(part.type_guid, gpt::types::AETHERION_DATA);
    assert_eq!(part.name(), seraph_hal::datapart::NAME);
    let logs = usb::logs().expect("selftest: no log partition");
    assert_ne!(part.index, logs.plan.index);
    let bs = u64::from(boot.info.block_size);
    let per = seraph_hal::datapart::FS_BLOCK / bs;
    let window = d.window_extents();
    assert_eq!(window, &[(part.first_lba, d.plan.fs_blocks * per)], "selftest: data window != SOVDATA");
    let end = part.first_lba + d.plan.fs_blocks * per;
    assert!(end <= part.last_lba + 1 && part.last_lba + 1 - end < per, "selftest: data window short of SOVDATA");
    assert!(part.first_lba >= g.header.first_usable && end <= g.header.last_usable + 1);
    assert!(end <= esp.first_lba || part.first_lba > esp.last_lba, "selftest: data window inside the ESP");
    for p in g.partitions.iter().filter(|p| p.index != part.index) {
        assert!(end <= p.first_lba || part.first_lba > p.last_lba, "selftest: data window overlaps #{}", p.index);
    }

    // The blocks on either side of it and the disk's metadata, refused
    // before any command.
    let probes = [
        ("protective MBR", 0),
        ("primary GPT header", 1),
        ("GPT entries", g.header.entries_lba),
        ("ESP boot sector", esp.first_lba),
        ("SOVLOGS boot sector", logs.plan.first_lba),
        ("block before SOVDATA", part.first_lba - 1),
        ("block after SOVDATA", end),
        ("backup GPT header", boot.info.blocks - 1),
    ];
    let (mut written, mut refused) = (0, 0);
    for (i, &(what, lba)) in probes.iter().enumerate() {
        let (r, w, f) = usb::data_window_probe(lba);
        assert_eq!(r, Err(UsbError::NotWritable), "selftest: write to the {} (LBA {}) not refused", what, lba);
        if i == 0 {
            (written, refused) = (w, f);
        }
        assert_eq!((w, f), (written, refused + i as u64), "selftest: counters after the {} probe", what);
    }
    kprintln!(
        "selftest: SOVDATA write window = partition #{}, LBA {}..{} ({} blocks of {} B); {} writes beside it and to the GPT, ESP and SOVLOGS refused before any command",
        part.index,
        part.first_lba,
        end,
        end - part.first_lba,
        bs,
        probes.len()
    );

    // Ring 3 unlocks it (a wrong passphrase first, refused and backed off).
    let pid = linux::spawn(
        "/bin/lxtest",
        &["lxtest", "unlock", DATA_WRONG_PASSPHRASE, DATA_PASSPHRASE],
        ENV,
        Rights::READ | Rights::WRITE,
    )
    .expect("selftest: spawn lxtest unlock");
    assert_eq!(linux::wait(pid), Some(ExitStatus::Code(0)), "selftest: lxtest unlock failed");
    assert_eq!(crate::data::status(), (crate::data::state::UNLOCKED, 0, 0), "selftest: /data not unlocked");
    data_tamper();

    // Ring 3: a writer and a reader.
    let pid = linux::spawn("/bin/lxtest", &["lxtest", "data"], ENV, Rights::READ | Rights::WRITE)
        .expect("selftest: spawn lxtest data");
    assert_eq!(linux::wait(pid), Some(ExitStatus::Code(0)), "selftest: lxtest data failed");
    let pid = linux::spawn("/bin/lxtest", &["lxtest", "data", "ro"], ENV, Rights::READ)
        .expect("selftest: spawn lxtest data ro");
    assert_eq!(linux::wait(pid), Some(ExitStatus::Code(0)), "selftest: lxtest data ro failed");
    crate::selftest::wait_threads_gone();

    // The counter on the volume, through the kernel.
    let count = crate::data::with(|v, _| v.fs().read_file("/boots")).expect("selftest: /data gone");
    let count = count.expect("selftest: /data/boots");
    let (_, w, f) = usb::data_window_probe(0);
    assert!(w > written, "selftest: lxtest data wrote nothing");
    kprintln!(
        "selftest: /data/boots reads {} through the volume; {} blocks written in all, {} writes outside the windows refused",
        core::str::from_utf8(&count).unwrap_or("?").trim(),
        w,
        f
    );
}

/// The self-test stick's `/data` passphrase (xtask writes the same).
const DATA_PASSPHRASE: &str = "aetherion self-test data passphrase";
/// A passphrase one letter off.
const DATA_WRONG_PASSPHRASE: &str = "aetherion self-test data passphrasE";

/// A flipped ciphertext bit of `/README`'s extent on the stick reads as
/// corrupt (the block MAC, checked before decrypting); put back, it reads.
fn data_tamper() {
    use cherub_fs::BlockDevice;
    let out = crate::data::with(|v, _| {
        let fs = v.fs();
        let obj = fs.lookup("/README").expect("selftest: /data/README");
        let want = fs.read_file("/README").expect("selftest: read /data/README");
        let (block, _) = fs.locate(obj, 0).expect("locate").expect("an extent");
        let mut b = alloc::vec![0u8; cherub_fs::BLOCK_SIZE];
        fs.device_mut().read_blocks(block, &mut b).expect("selftest: raw read");
        assert!(!b.windows(9).any(|w| w == b"Aetherion"), "selftest: /data/README in clear on the stick");
        let saved = b.clone();
        b[7] ^= 0x10;
        fs.device_mut().write_blocks(block, &b).expect("selftest: raw write");
        fs.drop_caches();
        let tampered = fs.read_file("/README");
        fs.device_mut().write_blocks(block, &saved).expect("selftest: raw write back");
        fs.device_mut().flush().expect("selftest: flush");
        fs.drop_caches();
        let back = fs.read_file("/README");
        (block, tampered, back.ok() == Some(want))
    })
    .expect("selftest: /data gone");
    let (block, tampered, restored) = out;
    assert_eq!(tampered, Err(cherub_fs::FsError::Corrupt { block }), "selftest: a tampered /data block read");
    assert!(restored, "selftest: /data/README did not read back once restored");
    kprintln!(
        "selftest: /data tamper: a flipped ciphertext bit in /README's extent (block {}) reads Corrupt; restored, it reads back",
        block
    );
}
