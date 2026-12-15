//! Host tests: Bulk-Only mass storage against the simulated xHCI. The read
//! tests also check that no write-class command ever reached a disk; the
//! write tests that writes land only inside a [`WriteWindow`].

use alloc::vec;
use alloc::vec::Vec;

use crate::msc::Sense;
use crate::sim::{Sim, SimClock, SimDevice, SimDma, SimRegs, SimRouter};
use crate::spec::{Configuration, speed};
use crate::xhci::{Config, DISK_BUFFER_PAGES, Topo, WriteWindow, Xhci};
use crate::{Dma, PAGE, UsbError};

type X = Xhci<SimRegs, SimDma, SimClock>;

fn bare() -> Sim {
    let sim = Sim::new();
    for p in 1..=5 {
        sim.unplug(p);
    }
    sim
}

fn bring_up(sim: &Sim, storage: bool) -> X {
    let mut router = SimRouter::default();
    let cfg = Config { storage, ..Config::default() };
    Xhci::init(sim.regs(), sim.dma(), sim.clock(), &mut router, cfg).map_err(|(e, _, _)| e).expect("init")
}

/// `blocks` blocks of `bs` bytes, each starting with its LBA (u64 LE) and
/// filled with its low byte.
fn pattern(blocks: u64, bs: usize) -> Vec<u8> {
    let mut d = vec![0u8; blocks as usize * bs];
    for (lba, b) in d.chunks_mut(bs).enumerate() {
        b.fill(lba as u8);
        b[..8].copy_from_slice(&(lba as u64).to_le_bytes());
    }
    d
}

fn disk_id(x: &X) -> u32 {
    x.disks().next().and_then(|d| d.disk).expect("a disk").id
}

/// Nothing written, no IOMMU fault, the driver's pages exactly the mapped
/// ones.
fn clean(sim: &Sim, x: &X, port: usize) {
    assert_eq!(x.pages(), x.dma().mapped_pages(), "the driver's pages are exactly the mapped ones");
    let hc = sim.0.borrow();
    assert!(hc.faults.is_empty(), "IOMMU faults: {:x?}", hc.faults);
    drop(hc);
    if let Some(d) = sim.device(port)
        && let Some(m) = d.msc
    {
        assert_eq!(m.writes, 0, "a write-class command reached the disk: {:x?}", m.opcodes);
    }
}

#[test]
fn reads_a_disk_and_nothing_else() {
    let sim = bare();
    let data = pattern(8192, 512);
    sim.plug(1, SimDevice::disk(data.clone(), 512));
    let mut x = bring_up(&sim, true);
    assert_eq!(x.enumerate(), 1);
    let info = x.disks().next().expect("disk").clone();
    let disk = info.disk.expect("disk info");
    assert_eq!((info.kind(), info.speed, info.slot != 0), ("disk", speed::HIGH, true));
    assert_eq!((disk.block_size, disk.blocks, disk.bytes(), disk.max_lun), (512, 8192, 4 << 20, 0));
    assert_eq!(disk.model(), "QEMU QEMU HARDDISK 2.5+");
    assert!(disk.inquiry.removable);
    assert_eq!(x.pages(), x.dma().mapped_pages());
    // Rings, contexts, the command page and the data buffers.
    let before = x.dma().mapped_pages();

    let mut one = vec![0u8; 512];
    x.read_blocks(disk.id, 0, &mut one).expect("LBA 0");
    assert_eq!(one, data[..512]);
    // 200 blocks: two data stages (128 + 72 blocks), each one chained TD.
    let mut many = vec![0u8; 200 * 512];
    x.read_blocks(disk.id, 100, &mut many).expect("100..300");
    assert_eq!(many, data[100 * 512..300 * 512]);
    let mut last = vec![0u8; 512];
    x.read_blocks(disk.id, 8191, &mut last).expect("last block");
    assert_eq!(last, data[8191 * 512..]);
    assert_eq!(x.stats().blocks_read, 202);

    // Refused before anything is sent.
    let sent = sim.device(1).and_then(|d| d.msc).expect("msc").opcodes.len();
    assert_eq!(x.read_blocks(disk.id, 8191, &mut vec![0u8; 1024]), Err(UsbError::OutOfRange), "past the end");
    assert_eq!(x.read_blocks(disk.id, u64::MAX, &mut one), Err(UsbError::OutOfRange), "overflow");
    assert_eq!(x.read_blocks(disk.id, 0, &mut vec![0u8; 511]), Err(UsbError::OutOfRange), "not whole blocks");
    assert_eq!(x.read_blocks(disk.id, 0, &mut []), Err(UsbError::OutOfRange), "empty");
    assert_eq!(x.read_blocks(disk.id + 1, 0, &mut one), Err(UsbError::NoDevice));
    let m = sim.device(1).and_then(|d| d.msc).expect("msc");
    assert_eq!(m.opcodes.len(), sent, "nothing sent for a refused read");
    // INQUIRY, TEST UNIT READY, READ CAPACITY(10), then READ(10) only.
    assert_eq!(&m.opcodes[..3], &[0x12, 0x00, 0x25]);
    assert!(m.opcodes[3..].iter().all(|&o| o == 0x28), "{:x?}", m.opcodes);
    assert_eq!((m.clear_halts, m.resets, m.writes), (0, 0, 0));
    assert_eq!(x.dma().mapped_pages(), before, "reads allocate nothing");
    clean(&sim, &x, 1);

    let dma = {
        let (_, dma) = x.shutdown();
        dma
    };
    assert_eq!(dma.mapped_pages(), 0);
}

#[test]
fn storage_off_lists_the_stick_and_sends_it_nothing() {
    let sim = bare();
    sim.plug(1, SimDevice::disk(pattern(64, 512), 512));
    let mut x = bring_up(&sim, false);
    x.enumerate();
    let d = x.devices().next().expect("listed").clone();
    assert_eq!((d.kind(), d.slot, d.disk), ("mass storage", 0, None));
    assert_eq!(x.disks().count(), 0);
    assert!(sim.device(1).and_then(|d| d.msc).expect("msc").opcodes.is_empty());
    clean(&sim, &x, 1);
}

#[test]
fn superspeed_4k_blocks_and_hubs() {
    // A SuperSpeed stick with 4 KiB blocks on a USB3 port.
    let sim = bare();
    let mut ss = SimDevice::storage();
    ss.msc = Some(crate::sim::SimMsc::new(pattern(256, 4096), 4096));
    sim.plug(5, ss);
    let mut x = bring_up(&sim, true);
    x.enumerate();
    let disk = x.disks().next().and_then(|d| d.disk).expect("disk");
    assert_eq!((disk.block_size, disk.blocks), (4096, 256));
    // 20 blocks of 4 KiB = 80 KiB: two data stages of 16 + 4 blocks.
    let mut buf = vec![0u8; 20 * 4096];
    x.read_blocks(disk.id, 3, &mut buf).expect("read");
    assert_eq!(buf, pattern(256, 4096)[3 * 4096..23 * 4096]);
    assert_eq!(DISK_BUFFER_PAGES as u64 * PAGE, 16 * 4096);
    clean(&sim, &x, 5);

    // A stick behind a high-speed hub, next to a keyboard.
    let sim = bare();
    let mut hub = SimDevice::hs_hub(4, false);
    let h = hub.hub.as_mut().expect("hub");
    h.ports[0].dev = Some(alloc::boxed::Box::new(SimDevice::disk(pattern(128, 512), 512)));
    h.ports[1].dev = Some(alloc::boxed::Box::new(SimDevice::keyboard()));
    sim.plug(2, hub);
    let mut x = bring_up(&sim, true);
    x.enumerate();
    let stick = x.disks().next().expect("disk behind the hub").clone();
    assert_eq!(stick.topo(), Topo::root(2).child(1).expect("child"));
    let mut b = vec![0u8; 512];
    x.read_blocks(stick.disk.expect("disk").id, 127, &mut b).expect("read");
    assert_eq!(b[..8], 127u64.to_le_bytes());
    assert_eq!(x.devices().filter(|d| d.keyboards == 1).count(), 1);
    assert_eq!(x.pages(), x.dma().mapped_pages());
}

#[test]
fn past_two_terabytes_reads_use_the_16_byte_commands() {
    let sim = bare();
    let mut dev = SimDevice::disk(pattern(16, 512), 512);
    if let Some(m) = dev.msc.as_mut() {
        m.blocks = (1 << 32) + 100;
    }
    sim.plug(1, dev);
    let mut x = bring_up(&sim, true);
    x.enumerate();
    let disk = x.disks().next().and_then(|d| d.disk).expect("disk");
    assert_eq!(disk.blocks, (1 << 32) + 100);
    let mut b = vec![0xffu8; 1024];
    x.read_blocks(disk.id, (1 << 32) + 98, &mut b).expect("the last two blocks");
    assert!(b.iter().all(|&v| v == 0));
    // Below 2^32 a READ(10) still reads the medium.
    x.read_blocks(disk.id, 15, &mut b[..512]).expect("read");
    assert_eq!(b[..8], 15u64.to_le_bytes());
    let ops = sim.device(1).and_then(|d| d.msc).expect("msc").opcodes;
    assert_eq!(&ops[..4], &[0x12, 0x00, 0x25, 0x9e], "READ CAPACITY(10) said 2^32 - 1: (16) asked");
    assert_eq!(&ops[4..], &[0x88, 0x28]);
    clean(&sim, &x, 1);
}

#[test]
fn readiness_is_waited_for_and_a_missing_medium_refused() {
    let sim = bare();
    let mut dev = SimDevice::disk(pattern(64, 512), 512);
    if let Some(m) = dev.msc.as_mut() {
        m.not_ready = 3;
        m.max_lun = 1;
    }
    sim.plug(1, dev);
    let mut x = bring_up(&sim, true);
    x.enumerate();
    let disk = x.disks().next().and_then(|d| d.disk).expect("ready after three unit attentions");
    assert_eq!(disk.max_lun, 1);
    let ops = sim.device(1).and_then(|d| d.msc).expect("msc").opcodes;
    assert_eq!(&ops[..8], &[0x12, 0x00, 0x03, 0x00, 0x03, 0x00, 0x03, 0x00]);
    clean(&sim, &x, 1);

    // A card reader without a card: listed with the sense, slot released.
    let sim = bare();
    let mut dev = SimDevice::disk(Vec::new(), 512);
    if let Some(m) = dev.msc.as_mut() {
        m.no_medium = true;
        m.stall_max_lun = true;
    }
    sim.plug(1, dev);
    let mut x = bring_up(&sim, true);
    x.enumerate();
    assert_eq!(x.disks().count(), 0);
    let d = x.devices().next().expect("listed").clone();
    assert_eq!(d.error, Some(UsbError::Scsi(Sense { key: Sense::NOT_READY, asc: 0x3a, ascq: 0 })));
    assert_eq!(d.slot, 0);
    assert_eq!(sim.slots_in_use(), 0);
    clean(&sim, &x, 1);

    // Not a disk (a CD drive): refused after INQUIRY.
    let sim = bare();
    let mut dev = SimDevice::disk(pattern(4, 512), 512);
    if let Some(m) = dev.msc.as_mut() {
        m.device_type = 5;
    }
    sim.plug(1, dev);
    let mut x = bring_up(&sim, true);
    x.enumerate();
    assert_eq!(x.disks().count(), 0);
    assert!(matches!(x.devices().next().and_then(|d| d.error), Some(UsbError::NotSupported(_))));
    assert_eq!(sim.device(1).and_then(|d| d.msc).expect("msc").opcodes, vec![0x12]);
    clean(&sim, &x, 1);
}

#[test]
fn stalls_are_cleared_and_the_disk_kept() {
    let sim = bare();
    sim.plug(1, SimDevice::disk(pattern(64, 512), 512));
    let mut x = bring_up(&sim, true);
    x.enumerate();
    let id = disk_id(&x);

    // The medium shrank under the driver: the device fails the READ and
    // stalls its data stage; the halt is cleared, the CSW read, the sense
    // fetched, and the disk stays usable.
    sim.with_device(&[1], |d| {
        if let Some(m) = d.msc.as_mut() {
            m.blocks = 32;
        }
    });
    let mut b = vec![0u8; 512];
    assert_eq!(
        x.read_blocks(id, 40, &mut b),
        Err(UsbError::Scsi(Sense { key: Sense::ILLEGAL_REQUEST, asc: 0x21, ascq: 0 }))
    );
    assert_eq!(x.stats().disk_stalls, 1);
    x.read_blocks(id, 31, &mut b).expect("still usable");
    assert_eq!(b[..8], 31u64.to_le_bytes());

    // A stalled status stage: cleared, the CSW read on the second try.
    sim.with_device(&[1], |d| {
        if let Some(m) = d.msc.as_mut() {
            m.stall_csw = 1;
        }
    });
    x.read_blocks(id, 5, &mut b).expect("read after a CSW stall");
    assert_eq!(b[..8], 5u64.to_le_bytes());
    assert_eq!(x.stats().disk_stalls, 2);
    let m = sim.device(1).and_then(|d| d.msc).expect("msc");
    assert_eq!(m.clear_halts, 2, "CLEAR_FEATURE(ENDPOINT_HALT) on the device each time");
    assert_eq!(x.stats().disks_failed, 0);
    assert_eq!(x.disks().count(), 1);
    clean(&sim, &x, 1);
}

#[test]
fn protocol_violations_give_the_disk_up() {
    type Fault = fn(&mut crate::sim::SimMsc);
    let cases: [(&str, Fault, UsbError); 5] = [
        ("bad signature", |m| m.bad_csw = 1, UsbError::Storage("bad CSW")),
        ("wrong tag", |m| m.wrong_tag = 1, UsbError::Storage("bad CSW")),
        ("phase error", |m| m.phase_error = 1, UsbError::Storage("phase error")),
        ("short read", |m| m.short_read = 1, UsbError::Storage("short read")),
        ("silent", |m| m.hang = true, UsbError::Timeout("bulk IN transfer")),
    ];
    for (what, fault, want) in cases {
        let sim = bare();
        sim.plug(1, SimDevice::disk(pattern(512, 512), 512));
        // A controller that posts a second completion after a short packet
        // (the short read's mid-TD short): it must change nothing.
        sim.0.borrow_mut().spurious_success = true;
        let mut x = bring_up(&sim, true);
        x.enumerate();
        let id = disk_id(&x);
        sim.with_device(&[1], |d| {
            if let Some(m) = d.msc.as_mut() {
                fault(m);
            }
        });
        let mut b = vec![0u8; 64 * 512];
        assert_eq!(x.read_blocks(id, 0, &mut b), Err(want), "{what}");
        assert_eq!(x.stats().disks_failed, 1, "{what}");
        assert_eq!(x.disks().count(), 0, "{what}: given up");
        assert_eq!(x.devices().next().and_then(|d| d.error), Some(want), "{what}");
        assert_eq!(x.read_blocks(id, 0, &mut b[..512]), Err(UsbError::NoDevice), "{what}: nothing more is sent");
        // Both bulk endpoints were stopped (the silent disk's IN endpoint
        // still had a TD queued).
        assert!(sim.0.borrow().stops >= 1, "{what}");
        let mut out = Vec::new();
        x.service(&mut out);
        assert!(!x.broken(), "{what}: the controller is fine");
        clean(&sim, &x, 1);
        let (_, dma) = x.shutdown();
        assert_eq!(dma.mapped_pages(), 0, "{what}");
    }
}

#[test]
fn unplug_and_replug_is_a_new_disk() {
    let sim = bare();
    sim.plug(1, SimDevice::disk(pattern(64, 512), 512));
    let mut x = bring_up(&sim, true);
    x.enumerate();
    let id = disk_id(&x);
    let baseline = x.dma().mapped_pages();
    sim.unplug(1);
    let mut out = Vec::new();
    x.service(&mut out);
    assert_eq!(x.disks().count(), 0);
    assert_eq!(x.read_blocks(id, 0, &mut vec![0u8; 512]), Err(UsbError::NoDevice));
    assert_eq!(
        x.dma().mapped_pages(),
        baseline - 4 - 3 - DISK_BUFFER_PAGES,
        "slot pages, EP0 ring, both bulk rings, the command page and the buffers released"
    );
    sim.plug(1, SimDevice::disk(pattern(64, 512), 512));
    x.service(&mut out);
    let again = disk_id(&x);
    assert_ne!(again, id, "the same stick plugged in again is a new disk");
    assert_eq!(x.read_blocks(id, 0, &mut vec![0u8; 512]), Err(UsbError::NoDevice));
    x.read_blocks(again, 0, &mut vec![0u8; 512]).expect("the new disk reads");
    assert_eq!(x.dma().mapped_pages(), baseline);
    clean(&sim, &x, 1);
}

#[test]
fn configuration_walk_finds_bulk_only_interfaces() {
    // A UAS stick: alternate 0 is Bulk-Only, alternate 1 UAS (ignored).
    let mut c = vec![9, 2, 0, 0, 1, 1, 0, 0x80, 50];
    c.extend_from_slice(&[9, 4, 0, 0, 2, 8, 6, 0x50, 0]);
    c.extend_from_slice(&[7, 5, 0x81, 2, 0, 4, 0, 6, 48, 4, 0, 0, 0]);
    c.extend_from_slice(&[7, 5, 0x02, 2, 0, 4, 0, 6, 48, 7, 0, 0, 0]);
    c.extend_from_slice(&[9, 4, 0, 1, 4, 8, 6, 0x62, 0]);
    c.extend_from_slice(&[7, 5, 0x83, 2, 0, 4, 0, 6, 48, 15, 0, 0, 0]);
    let total = c.len() as u16;
    c[2..4].copy_from_slice(&total.to_le_bytes());
    let st = Configuration::parse(&c).and_then(|c| c.storage).expect("storage");
    assert_eq!((st.interface, st.bulk_in.address, st.bulk_out.address), (0, 0x81, 0x02));
    assert_eq!((st.bulk_in.max_packet, st.bulk_in.burst, st.bulk_out.burst), (1024, 4, 7));

    // Not Bulk-Only (CBI), or only one bulk endpoint: nothing.
    let mut cbi = c.clone();
    cbi[16] = 0x00;
    assert_eq!(Configuration::parse(&cbi).and_then(|c| c.storage), None);
    let mut one = vec![9, 2, 0, 0, 1, 1, 0, 0x80, 50, 9, 4, 0, 0, 1, 8, 6, 0x50, 0, 7, 5, 0x81, 2, 0, 2, 0];
    let total = one.len() as u16;
    one[2..4].copy_from_slice(&total.to_le_bytes());
    assert_eq!(Configuration::parse(&one).and_then(|c| c.storage), None);
}

fn sent(sim: &Sim, port: usize) -> usize {
    sim.device(port).and_then(|d| d.msc).expect("msc").opcodes.len()
}

#[test]
fn write_windows_are_checked() {
    assert_eq!(WriteWindow::new(1, vec![]), None, "no extent");
    assert_eq!(WriteWindow::new(1, vec![(5, 0)]), None, "empty extent");
    assert_eq!(WriteWindow::new(1, vec![(u64::MAX, 2)]), None, "wraps");
    assert_eq!(WriteWindow::new(1, vec![(10, 5), (14, 2)]), None, "overlap");
    let w = WriteWindow::new(7, vec![(20, 4), (10, 5), (15, 2)]).expect("window");
    assert_eq!((w.disk(), w.extents(), w.blocks()), (7, &[(10, 5), (15, 2), (20, 4)][..], 11));
    assert!(w.allows(10, 5) && w.allows(15, 2) && w.allows(23, 1) && w.allows(12, 1));
    assert!(!w.allows(14, 2), "adjacent extents are never spanned");
    assert!(!w.allows(9, 1) && !w.allows(17, 1) && !w.allows(24, 1) && !w.allows(19, 2));
    assert!(!w.allows(10, 0), "empty");
    assert!(!w.allows(u64::MAX, 2), "overflow");
}

#[test]
fn writes_land_only_inside_the_window() {
    let sim = bare();
    let a = pattern(4096, 512);
    let b = pattern(4096, 512);
    sim.plug(1, SimDevice::disk(a.clone(), 512));
    sim.plug(2, SimDevice::disk(b.clone(), 512));
    let mut x = bring_up(&sim, true);
    assert_eq!(x.enumerate(), 2);
    let ids: Vec<(u32, usize)> = x.disks().map(|d| (d.disk.expect("disk").id, usize::from(d.topo().root))).collect();
    let (id_a, _) = *ids.iter().find(|i| i.1 == 1).expect("disk on port 1");
    let before = x.dma().mapped_pages();
    let w = WriteWindow::new(id_a, vec![(100, 8), (300, 256)]).expect("window");

    let rec: Vec<u8> = (0..8 * 512).map(|i| (i * 7 + 3) as u8).collect();
    x.write_blocks(&w, 100, &rec).expect("write 100..108");
    // 200 blocks: two data stages (128 + 72 blocks), each one chained TD.
    let big: Vec<u8> = (0..200 * 512).map(|i| (i % 251) as u8).collect();
    x.write_blocks(&w, 300, &big).expect("write 300..500");
    x.sync_cache(&w).expect("sync");
    let mut back = vec![0u8; 8 * 512];
    x.read_blocks(id_a, 100, &mut back).expect("read back");
    assert_eq!(back, rec);
    let mut back = vec![0u8; 200 * 512];
    x.read_blocks(id_a, 300, &mut back).expect("read back");
    assert_eq!(back, big);
    assert_eq!(x.stats().blocks_written, 208);

    // Refused before anything is sent: across the extent's ends, the gap,
    // past the disk, partial blocks.
    let n = sent(&sim, 1);
    let one = vec![0xEEu8; 512];
    for (lba, len, err) in [
        (99, 512, UsbError::NotWritable),
        (107, 1024, UsbError::NotWritable),
        (108, 512, UsbError::NotWritable),
        (0, 512, UsbError::NotWritable),
        (556, 512, UsbError::NotWritable),
        (4095, 1024, UsbError::OutOfRange),
        (100, 511, UsbError::OutOfRange),
        (100, 0, UsbError::OutOfRange),
    ] {
        assert_eq!(x.write_blocks(&w, lba, &one.repeat(2)[..len]), Err(err), "LBA {lba}, {len} bytes");
    }
    assert_eq!(sent(&sim, 1), n, "nothing sent for a refused write");
    assert_eq!(x.stats().writes_refused, 5);

    let ma = sim.device(1).and_then(|d| d.msc).expect("msc");
    assert_eq!(ma.written, vec![(100, 8), (300, 128), (428, 72)]);
    assert_eq!(ma.syncs, 1);
    let mut want = a.clone();
    want[100 * 512..108 * 512].copy_from_slice(&rec);
    want[300 * 512..500 * 512].copy_from_slice(&big);
    assert_eq!(ma.disk, want, "only the window's blocks changed");
    // The other disk: never a write-class command, bytes unchanged.
    let mb = sim.device(2).and_then(|d| d.msc).expect("msc");
    assert_eq!((mb.writes, mb.syncs), (0, 0));
    assert_eq!(mb.disk, b);
    assert_eq!(x.dma().mapped_pages(), before, "writes allocate nothing");
    assert_eq!(x.pages(), x.dma().mapped_pages());

    // Unplugged and plugged in again: a new disk; the old window reaches
    // nothing.
    sim.unplug(1);
    let mut out = Vec::new();
    x.service(&mut out);
    sim.plug(1, SimDevice::disk(a.clone(), 512));
    x.service(&mut out);
    assert_eq!(x.write_blocks(&w, 100, &one), Err(UsbError::NoDevice));
    assert_eq!(x.sync_cache(&w), Err(UsbError::NoDevice));
    let m = sim.device(1).and_then(|d| d.msc).expect("msc");
    assert_eq!(m.writes, 0, "the new disk was never written");
}

#[test]
fn write_failures() {
    // Write protected: DATA PROTECT, its data stage stalled and cleared;
    // the disk is kept and still reads.
    let sim = bare();
    sim.plug(1, SimDevice::disk(pattern(256, 512), 512));
    let mut x = bring_up(&sim, true);
    x.enumerate();
    let id = disk_id(&x);
    with_msc(&sim, 1, |m| m.write_protect = true);
    let w = WriteWindow::new(id, vec![(16, 16)]).expect("window");
    let e = x.write_blocks(&w, 16, &vec![1u8; 1024]);
    assert!(matches!(e, Err(UsbError::Scsi(s)) if s.key == Sense::DATA_PROTECT), "{e:?}");
    let mut one = vec![0u8; 512];
    x.read_blocks(id, 16, &mut one).expect("still reads");
    assert_eq!(one, pattern(256, 512)[16 * 512..17 * 512]);
    let m = sim.device(1).and_then(|d| d.msc).expect("msc");
    assert!(m.clear_halts >= 1 && m.written.is_empty(), "{m:?}");
    assert!(x.stats().disk_stalls >= 1);
    // No SYNCHRONIZE CACHE: taken as synchronized.
    with_msc(&sim, 1, |m| {
        m.write_protect = false;
        m.no_sync = true;
    });
    x.write_blocks(&w, 16, &vec![2u8; 512]).expect("write");
    x.sync_cache(&w).expect("no cache to synchronize");
    // A disk that takes less than it was sent: given up.
    with_msc(&sim, 1, |m| m.short_write = 1);
    assert_eq!(x.write_blocks(&w, 17, &vec![3u8; 1024]), Err(UsbError::Storage("short write")));
    assert_eq!(x.disks().count(), 0);
    assert_eq!(x.write_blocks(&w, 16, &vec![3u8; 512]), Err(UsbError::NoDevice));
    assert_eq!(x.stats().disks_failed, 1);
    let m = sim.device(1).and_then(|d| d.msc).expect("msc");
    assert_eq!(m.written, vec![(16, 1)]);
    assert_eq!(m.disk[16 * 512..17 * 512], [2u8; 512]);
    assert_eq!(m.disk[17 * 512..18 * 512], pattern(256, 512)[17 * 512..18 * 512]);
    clean_faults(&sim, &x);
}

fn clean_faults(sim: &Sim, x: &X) {
    assert_eq!(x.pages(), x.dma().mapped_pages());
    assert!(sim.0.borrow().faults.is_empty());
}

fn with_msc(sim: &Sim, port: u8, f: impl FnOnce(&mut crate::sim::SimMsc)) {
    sim.with_device(&[port], |d| {
        if let Some(m) = d.msc.as_mut() {
            f(m);
        }
    });
}
