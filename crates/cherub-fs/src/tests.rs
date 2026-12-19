//! Host tests: B-tree splits, copy-on-write, crash consistency, snapshots,
//! corruption detection, deduplication/GC, content-bound attributes.

use alloc::collections::BTreeSet;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::format::{Key, ROOT_OBJECT};
use crate::{AetherionFs, BlockDevice, FsError, MemDisk, ObjectKind};

const KEY: [u8; 32] = [0x42; 32];

/// Deterministic pseudo-random bytes.
fn data(seed: u64, len: usize) -> Vec<u8> {
    let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect()
}

fn fresh(blocks: u64) -> AetherionFs<MemDisk> {
    let mut disk = MemDisk::new(blocks);
    AetherionFs::format(&mut disk, [9; 16]).unwrap();
    AetherionFs::mount(disk, KEY).unwrap()
}

fn remount(fs: AetherionFs<MemDisk>) -> AetherionFs<MemDisk> {
    AetherionFs::mount(fs.unmount().unwrap(), KEY).unwrap()
}

/// Every path under `/` with its content (`None` for directories), sorted.
fn tree_state<D: BlockDevice>(fs: &mut AetherionFs<D>) -> Vec<(String, Option<Vec<u8>>)> {
    let mut out = Vec::new();
    let mut dirs = alloc::vec![String::new()];
    while let Some(d) = dirs.pop() {
        let path = if d.is_empty() { String::from("/") } else { d.clone() };
        for e in fs.readdir(&path).unwrap() {
            let p = format!("{d}/{}", e.name);
            match e.kind {
                ObjectKind::Dir => {
                    out.push((p.clone(), None));
                    dirs.push(p);
                }
                ObjectKind::File => out.push((p.clone(), Some(fs.read_file(&p).unwrap()))),
                ObjectKind::Symlink => out.push((p.clone(), Some(fs.readlink(&p).unwrap().into_bytes()))),
            }
        }
    }
    out.sort();
    out
}

/// The blocks the allocator considers in use.
fn used_blocks(fs: &AetherionFs<MemDisk>) -> BTreeSet<u64> {
    (0..fs.info().total_blocks).filter(|b| fs.alloc.is_used(*b)).collect()
}

// ----------------------------------------------------------------------
// Files, directories, persistence
// ----------------------------------------------------------------------

#[test]
fn files_and_directories_persist_across_remount() {
    let mut fs = fresh(4096);
    assert_eq!(fs.info().generation, 1);
    fs.mkdir("/docs").unwrap();
    fs.mkdir("/docs/deep").unwrap();
    fs.write_file("/docs/readme.txt", b"aetherion").unwrap();
    let big = data(1, 300_000);
    fs.write_file("/docs/deep/blob.bin", &big).unwrap();
    fs.create("/empty").unwrap();
    assert!(fs.info().dirty);
    let g = fs.commit().unwrap();
    assert_eq!(g, 2);
    let before = tree_state(&mut fs);
    let digest = fs.stat("/docs/deep/blob.bin").unwrap().digest;

    let mut fs = remount(fs);
    assert_eq!(fs.info().generation, 2, "nothing dirty: unmount does not commit again");
    assert_eq!(tree_state(&mut fs), before);
    let st = fs.stat("/docs/deep/blob.bin").unwrap();
    assert_eq!((st.kind, st.size, st.digest), (ObjectKind::File, 300_000, digest));
    let names: Vec<String> = fs.readdir("/docs").unwrap().into_iter().map(|e| e.name).collect();
    assert_eq!(names, ["deep", "readme.txt"]);
    let mut buf = [0u8; 10];
    let obj = fs.lookup("/docs/deep/blob.bin").unwrap();
    assert_eq!(fs.read(obj, 299_995, &mut buf).unwrap(), 5);
    assert_eq!(&buf[..5], &big[299_995..]);
    assert_eq!(fs.read(obj, 400_000, &mut buf).unwrap(), 0);
    assert!(fs.stats().verified_reads > 0);
    assert_eq!(fs.scrub().unwrap().corrupt, Vec::<u64>::new());
}

#[test]
fn rename_moves_replaces_exchanges_and_refuses() {
    let mut fs = fresh(4096);
    fs.mkdir("/a").unwrap();
    fs.mkdir("/a/sub").unwrap();
    fs.mkdir("/b").unwrap();
    fs.write_file("/a/f", b"first").unwrap();
    fs.write_file("/a/sub/deep", b"deep").unwrap();
    fs.write_file("/b/g", b"second").unwrap();
    fs.commit().unwrap();
    let f_obj = fs.lookup("/a/f").unwrap();

    // A plain move across directories keeps the object (open handles stay valid).
    fs.rename("/a/f", "/b/f2", false, false).unwrap();
    assert_eq!(fs.stat("/a/f"), Err(FsError::NotFound));
    assert_eq!(fs.lookup("/b/f2").unwrap(), f_obj);
    assert_eq!(fs.read_file("/b/f2").unwrap(), b"first");
    // Onto itself: nothing changes.
    fs.rename("/b/f2", "/b/f2", false, false).unwrap();
    // Replacing a file: the old object is gone, its data unreachable.
    let g_obj = fs.lookup("/b/g").unwrap();
    fs.rename("/b/f2", "/b/g", false, false).unwrap();
    assert_eq!(fs.lookup("/b/g").unwrap(), f_obj);
    assert_eq!(fs.read_file("/b/g").unwrap(), b"first");
    assert_eq!(fs.stat_obj(g_obj), Err(FsError::NotFound), "the replaced object is deleted");
    assert_eq!(fs.readdir("/b").unwrap().len(), 1);
    // NOREPLACE, kind mismatches, non-empty target directory.
    fs.write_file("/b/h", b"h").unwrap();
    assert_eq!(fs.rename("/b/g", "/b/h", true, false), Err(FsError::Exists));
    assert_eq!(fs.rename("/a/sub", "/b/h", false, false), Err(FsError::NotDir));
    assert_eq!(fs.rename("/b/h", "/a/sub", false, false), Err(FsError::IsDir));
    fs.mkdir("/b/full").unwrap();
    fs.write_file("/b/full/x", b"x").unwrap();
    assert_eq!(fs.rename("/a/sub", "/b/full", false, false), Err(FsError::NotEmpty));
    // A directory may not move below itself.
    assert_eq!(fs.rename("/a", "/a/sub/a2", false, false), Err(FsError::InvalidMove));
    assert_eq!(FsError::InvalidMove.errno(), -22);
    assert_eq!(fs.rename("/none", "/b/z", false, false), Err(FsError::NotFound));
    assert_eq!(fs.rename("/b/g", "/none/z", false, false), Err(FsError::NotFound));
    // Directories move with their contents; an empty target dir is replaced.
    fs.mkdir("/b/empty").unwrap();
    fs.rename("/a/sub", "/b/empty", false, false).unwrap();
    assert_eq!(fs.read_file("/b/empty/deep").unwrap(), b"deep");
    // EXCHANGE swaps two entries (needs both).
    fs.rename("/b/g", "/b/h", false, true).unwrap();
    assert_eq!((fs.read_file("/b/g").unwrap(), fs.read_file("/b/h").unwrap()), (b"h".to_vec(), b"first".to_vec()));
    assert_eq!(fs.rename("/b/g", "/b/nope", false, true), Err(FsError::NotFound));
    assert_eq!(fs.rename("/b/empty", "/b/empty/deep", false, true), Err(FsError::InvalidMove));
    assert_eq!(fs.rename("/b/g", "/b/h", true, true), Err(FsError::InvalidMove));
    // Everything persists, and nothing is left for GC to find wrong.
    fs.commit().unwrap();
    let before = tree_state(&mut fs);
    let mut fs = remount(fs);
    assert_eq!(tree_state(&mut fs), before);
    fs.gc().unwrap();
    assert_eq!(fs.scrub().unwrap().corrupt, Vec::<u64>::new());
}

#[test]
fn holes_truncation_and_extent_boundaries() {
    let mut fs = fresh(2048);
    let f = fs.create("/sparse").unwrap();
    fs.write(f, 200_000, b"end").unwrap();
    assert_eq!(fs.stat_obj(f).unwrap().size, 200_003);
    assert_eq!(fs.locate(f, 0).unwrap(), None, "a hole has no extent");
    let all = fs.read_file("/sparse").unwrap();
    assert!(all[..200_000].iter().all(|b| *b == 0));
    assert_eq!(&all[200_000..], b"end");
    // A write straddling an extent boundary.
    fs.write(f, 65_530, b"0123456789").unwrap();
    let mut buf = [0u8; 10];
    fs.read(f, 65_530, &mut buf).unwrap();
    assert_eq!(&buf, b"0123456789");
    // Shrink then grow: the old bytes never come back.
    fs.truncate(f, 65_533).unwrap();
    fs.truncate(f, 300_000).unwrap();
    let all = fs.read_file("/sparse").unwrap();
    assert_eq!(all.len(), 300_000);
    assert_eq!(&all[65_530..65_533], b"012");
    assert!(all[65_533..].iter().all(|b| *b == 0));
    fs.truncate(f, 0).unwrap();
    assert_eq!(fs.read_file("/sparse").unwrap(), b"");
    let fs2 = remount(fs);
    let mut fs = fs2;
    assert_eq!(fs.stat("/sparse").unwrap().size, 0);
}

#[test]
fn name_and_structure_errors() {
    let mut fs = fresh(512);
    fs.mkdir("/d").unwrap();
    fs.write_file("/d/f", b"x").unwrap();
    assert_eq!(fs.mkdir("/d"), Err(FsError::Exists));
    assert_eq!(fs.create("/missing/f"), Err(FsError::NotFound));
    assert_eq!(fs.create("/d/f/x"), Err(FsError::NotDir));
    assert_eq!(fs.read_file("/d"), Err(FsError::IsDir));
    assert_eq!(fs.readdir("/d/f"), Err(FsError::NotDir));
    assert_eq!(fs.unlink("/d"), Err(FsError::NotEmpty));
    assert_eq!(fs.unlink("/"), Err(FsError::BadName));
    assert_eq!(fs.create("/a/../b"), Err(FsError::BadName));
    assert_eq!(fs.create("/./b"), Err(FsError::BadName));
    assert_eq!(fs.create(&format!("/{}", "n".repeat(256))), Err(FsError::NameTooLong));
    fs.create(&format!("/{}", "n".repeat(255))).unwrap();
    assert_eq!(fs.lookup("//d///f").unwrap(), fs.lookup("/d/f").unwrap(), "empty components are ignored");
    fs.unlink("/d/f").unwrap();
    fs.unlink("/d").unwrap();
    assert_eq!(fs.stat("/d"), Err(FsError::NotFound));
    assert_eq!(fs.snapshot(&"s".repeat(65)), Err(FsError::NameTooLong));
    assert_eq!(fs.rollback("nope"), Err(FsError::NoSuchSnapshot));
    fs.snapshot("s").unwrap();
    assert_eq!(fs.snapshot("s"), Err(FsError::SnapshotExists));
    // Object numbers are never reused.
    let a = fs.create("/a").unwrap();
    fs.unlink("/a").unwrap();
    assert!(fs.create("/a").unwrap() > a);
}

#[test]
fn abort_discards_the_open_transaction() {
    let mut fs = fresh(512);
    fs.write_file("/keep", b"committed").unwrap();
    fs.commit().unwrap();
    fs.write_file("/keep", b"scratch").unwrap();
    fs.create("/tmp").unwrap();
    fs.abort();
    assert_eq!(fs.read_file("/keep").unwrap(), b"committed");
    assert_eq!(fs.stat("/tmp"), Err(FsError::NotFound));
    assert!(!fs.info().dirty);
}

#[test]
fn content_digests_are_deterministic() {
    let run = || {
        let mut fs = fresh(1024);
        fs.mkdir("/m").unwrap();
        fs.write_file("/m/w", &data(5, 90_000)).unwrap();
        fs.write_file("/m/v", b"v").unwrap();
        fs.commit().unwrap();
        fs
    };
    let (mut a, mut b) = (run(), run());
    assert_eq!(a.info().root_digest, b.info().root_digest, "same operations, same Merkle root");
    assert_eq!(a.stat("/m").unwrap().digest, b.stat("/m").unwrap().digest);
    // Equal content gives equal file digests; different content does not.
    a.write_file("/copy", &data(5, 90_000)).unwrap();
    assert_eq!(a.stat("/copy").unwrap().digest, a.stat("/m/w").unwrap().digest);
    let before = a.stat("/m/w").unwrap().digest;
    let w = a.lookup("/m/w").unwrap();
    a.write(w, 89_999, b"!").unwrap();
    assert_ne!(a.stat("/m/w").unwrap().digest, before);
    // Directory digests follow their entries.
    let d = b.stat("/m").unwrap().digest;
    b.create("/m/new").unwrap();
    assert_ne!(b.stat("/m").unwrap().digest, d);
    b.unlink("/m/new").unwrap();
    assert_eq!(b.stat("/m").unwrap().digest, d);
}

// ----------------------------------------------------------------------
// B-tree
// ----------------------------------------------------------------------

fn raw_key(i: u64) -> Key {
    Key::new(1 << 40, 50, i)
}

#[test]
fn btree_splits_leaves_and_inner_nodes_and_survives_remount() {
    let mut fs = fresh(8192);
    let n = 20_000u64;
    // Insert in a scrambled (but deterministic) order.
    let order: Vec<u64> = (0..n).map(|i| (i * 7919) % n).collect();
    for &i in &order {
        assert_eq!(fs.raw_insert(raw_key(i), data(i, 40)).unwrap(), None);
    }
    let shape = fs.tree_shape().unwrap();
    assert!(shape.depth >= 3, "leaf and inner splits: {shape:?}");
    assert!(shape.inner >= 3);
    assert_eq!(shape.entries, n + 1, "plus the root directory inode");
    fs.commit().unwrap();
    let mut fs = remount(fs);
    for i in (0..n).step_by(97) {
        assert_eq!(fs.raw_get(raw_key(i)).unwrap().unwrap(), data(i, 40));
    }
    let r = fs.raw_range(raw_key(1000), raw_key(1500)).unwrap();
    assert_eq!(r.len(), 500);
    assert!(r.windows(2).all(|w| w[0].0 < w[1].0));
    assert_eq!(r[0].0, raw_key(1000));
    // Replace returns the old value.
    assert_eq!(fs.raw_insert(raw_key(7), b"seven".to_vec()).unwrap(), Some(data(7, 40)));
    // Delete every other key, then the rest.
    for i in (0..n).step_by(2) {
        assert!(fs.raw_remove(raw_key(i)).unwrap().is_some());
    }
    assert_eq!(fs.raw_remove(raw_key(0)).unwrap(), None);
    fs.commit().unwrap();
    let mut fs = remount(fs);
    assert_eq!(fs.raw_get(raw_key(7)).unwrap().unwrap(), b"seven");
    assert_eq!(fs.raw_get(raw_key(8)).unwrap(), None);
    assert_eq!(fs.raw_range(raw_key(0), raw_key(n)).unwrap().len(), (n / 2) as usize);
    for i in (1..n).step_by(2) {
        fs.raw_remove(raw_key(i)).unwrap();
    }
    let shape = fs.tree_shape().unwrap();
    assert_eq!((shape.depth, shape.entries), (1, 1), "collapsed back to one leaf: {shape:?}");
    assert_eq!(fs.stat("/").unwrap().kind, ObjectKind::Dir);
    fs.commit().unwrap();
    // Once the previous generation no longer holds the big tree, its
    // blocks are reclaimed.
    fs.write_file("/x", b"x").unwrap();
    fs.commit().unwrap();
    let report = fs.gc().unwrap();
    assert!(report.live < 10, "{report:?}");
}

#[test]
fn byte_splits_keep_large_values_within_a_block() {
    let mut fs = fresh(2048);
    // Mixed sizes up to the maximum value: every split must leave both
    // halves encodable (encode_node asserts).
    for i in 0..600u64 {
        let len = match i % 5 {
            0 => crate::format::MAX_VALUE,
            1 => 3,
            2 => 900,
            3 => 1500,
            _ => (i as usize * 37) % crate::format::MAX_VALUE,
        };
        fs.raw_insert(raw_key(i * 13 % 600), data(i, len)).unwrap();
    }
    assert_eq!(fs.raw_insert(raw_key(1), alloc::vec![0; crate::format::MAX_VALUE + 1]), Err(FsError::ValueTooLarge));
    fs.commit().unwrap();
    let mut fs = remount(fs);
    assert_eq!(fs.raw_range(raw_key(0), raw_key(600)).unwrap().len(), 600);
    assert!(fs.tree_shape().unwrap().leaves > 50);
}

#[test]
fn modifying_one_key_rewrites_exactly_one_path() {
    let mut fs = fresh(8192);
    for i in 0..10_000 {
        fs.raw_insert(raw_key(i), data(i, 40)).unwrap();
    }
    fs.commit().unwrap();
    let depth = fs.tree_shape().unwrap().depth as u64;
    let before = fs.stats().nodes_written;
    fs.raw_insert(raw_key(5_000), b"x".to_vec()).unwrap();
    fs.raw_insert(raw_key(5_001), b"y".to_vec()).unwrap(); // same leaf: copied once
    fs.commit().unwrap();
    assert_eq!(fs.stats().nodes_written - before, depth);
}

// ----------------------------------------------------------------------
// Copy-on-write and crash consistency
// ----------------------------------------------------------------------

#[test]
fn commits_never_overwrite_blocks_a_surviving_root_references() {
    let mut fs = fresh(4096);
    for round in 0..12u64 {
        fs.gc().unwrap();
        let protected = used_blocks(&fs);
        let logged = fs.device().log.len();
        fs.write_file(&format!("/f{}", round % 4), &data(round, 70_000 + round as usize * 1000)).unwrap();
        if round % 3 == 0 {
            let _ = fs.unlink(&format!("/f{}", (round + 1) % 4));
        }
        fs.commit().unwrap();
        for &b in &fs.device().log[logged..] {
            assert!(b < 2 || !protected.contains(&b), "round {round}: block {b} was live and got overwritten");
        }
    }
}

/// Apply the "B" changes to a volume holding state "A".
fn change_a_to_b<D: BlockDevice>(fs: &mut AetherionFs<D>) -> Result<u64, FsError> {
    fs.write_file("/a.txt", b"alpha, revised")?;
    fs.unlink("/d/b.bin")?;
    fs.write_file("/d/c.bin", &data(3, 70_000))?;
    fs.mkdir("/e")?;
    fs.commit()
}

#[test]
fn power_loss_at_any_write_leaves_the_old_or_the_new_state() {
    let mut disk = MemDisk::new(1024).with_write_cache();
    AetherionFs::format(&mut disk, [1; 16]).unwrap();
    let mut fs = AetherionFs::mount(disk, KEY).unwrap();
    fs.write_file("/a.txt", b"alpha").unwrap();
    fs.mkdir("/d").unwrap();
    fs.write_file("/d/b.bin", &data(2, 100_000)).unwrap();
    fs.commit().unwrap();
    let state_a = tree_state(&mut fs);
    let base = fs.unmount().unwrap();
    assert_eq!(base.pending_writes(), 0);

    // How many block writes does the change take?
    let mut probe = AetherionFs::mount(base.clone(), KEY).unwrap();
    let w0 = probe.device().stats.blocks_written;
    change_a_to_b(&mut probe).unwrap();
    let total = probe.device().stats.blocks_written - w0;
    let state_b = tree_state(&mut probe);
    assert_ne!(state_a, state_b);
    assert!(total > 20);

    let keeps: [&dyn Fn(usize) -> bool; 5] = [&|_| true, &|_| false, &|i| i % 2 == 0, &|i| i % 2 == 1, &|i| i < 3];
    let (mut saw_a, mut saw_b) = (0, 0);
    for budget in 0..=total + 1 {
        let mut d = base.clone();
        d.cut_power_after(budget);
        let mut fs = AetherionFs::mount(d, KEY).unwrap();
        let ok = change_a_to_b(&mut fs).is_ok();
        assert_eq!(ok, budget >= total, "budget {budget}");
        if !ok {
            // Nothing more is accepted after a failed commit.
            assert!(matches!(fs.commit(), Ok(_) | Err(FsError::Poisoned)));
        }
        let crashed = fs.device().clone();
        for keep in keeps {
            let mut fs = AetherionFs::mount(crashed.power_loss(keep), KEY).unwrap();
            let s = tree_state(&mut fs);
            if s == state_a {
                assert!(!ok, "budget {budget}: a completed commit was lost");
                saw_a += 1;
            } else {
                assert_eq!(s, state_b, "budget {budget}: neither old nor new state");
                saw_b += 1;
            }
            assert!(fs.scrub().unwrap().corrupt.is_empty(), "budget {budget}");
            // And the recovered volume keeps working.
            fs.write_file("/after", b"ok").unwrap();
            fs.commit().unwrap();
        }
    }
    assert!(saw_a > 0 && saw_b > 0, "both outcomes exercised ({saw_a} old, {saw_b} new)");
}

#[test]
fn torn_superblock_falls_back_to_the_previous_commit() {
    let mut fs = fresh(512);
    fs.write_file("/x", b"one").unwrap();
    let g1 = fs.commit().unwrap();
    fs.write_file("/x", b"two").unwrap();
    let g2 = fs.commit().unwrap();
    let newest = fs.superblock().slot();
    let mut disk = fs.unmount().unwrap();
    disk.corrupt(newest, 100, 0x10);
    let mut fs = AetherionFs::mount(disk, KEY).unwrap();
    assert_eq!(fs.info().generation, g1);
    assert_eq!(fs.read_file("/x").unwrap(), b"one");
    // Writing again moves on from g1 (the torn slot is simply reused).
    fs.write_file("/x", b"three").unwrap();
    assert_eq!(fs.commit().unwrap(), g1 + 1);
    let _ = g2;
    let mut disk = fs.unmount().unwrap();
    disk.corrupt(0, 7, 1);
    disk.corrupt(1, 7, 1);
    assert_eq!(AetherionFs::mount(disk, KEY).err(), Some(FsError::NotFormatted));
}

#[test]
fn io_errors_poison_the_volume_but_not_the_disk() {
    let mut fs = fresh(512);
    fs.write_file("/x", b"safe").unwrap();
    fs.commit().unwrap();
    fs.write_file("/x", b"lost").unwrap();
    fs.device_mut().cut_power_after(0);
    assert_eq!(fs.commit(), Err(FsError::Io(crate::IoError::PowerLoss)));
    assert_eq!(fs.commit(), Err(FsError::Poisoned));
    assert_eq!(fs.create("/y"), Err(FsError::Poisoned));
    let disk = fs.device().power_loss(|_| true);
    let mut fs = AetherionFs::mount(disk, KEY).unwrap();
    assert_eq!(fs.read_file("/x").unwrap(), b"safe");
}

// ----------------------------------------------------------------------
// Snapshots
// ----------------------------------------------------------------------

#[test]
fn snapshots_are_constant_time_and_rollback_restores_everything() {
    let mut fs = fresh(8192);
    fs.write_file("/seed", b"0").unwrap();
    fs.commit().unwrap();
    let cost = |fs: &mut AetherionFs<MemDisk>, name: &str| {
        let w = fs.device().stats.blocks_written;
        fs.snapshot(name).unwrap();
        fs.device().stats.blocks_written - w
    };
    let small = cost(&mut fs, "tiny");
    for i in 0..300 {
        fs.write_file(&format!("/f{i:03}"), &data(i, 5_000)).unwrap();
    }
    fs.mkdir("/dir").unwrap();
    fs.commit().unwrap();
    let big = cost(&mut fs, "big");
    assert_eq!(small, big, "snapshot cost does not depend on filesystem size");
    assert!(big <= 3, "a snapshot record and a superblock: {big}");
    let state_big = tree_state(&mut fs);
    let root_big = fs.info().root_digest;

    // Mutate everything: delete, overwrite, create, plus uncommitted work.
    for i in 0..150 {
        fs.unlink(&format!("/f{i:03}")).unwrap();
    }
    fs.write_file("/f200", b"clobbered").unwrap();
    fs.write_file("/dir/new", b"new").unwrap();
    fs.commit().unwrap();
    fs.write_file("/uncommitted", b"u").unwrap();
    assert_eq!(fs.read_snapshot_file("big", "/f000").unwrap(), data(0, 5_000));
    assert_eq!(fs.readdir_snapshot("big", "/dir").unwrap(), Vec::new());

    let w = fs.device().stats.blocks_written;
    fs.rollback("big").unwrap();
    assert_eq!(fs.device().stats.blocks_written - w, 1, "rollback writes only a superblock");
    assert_eq!(tree_state(&mut fs), state_big);
    assert_eq!(fs.info().root_digest, root_big);

    // Roll further back, then forward again: snapshots are not consumed.
    fs.rollback("tiny").unwrap();
    assert_eq!(fs.readdir("/").unwrap().len(), 1);
    let mut fs = remount(fs);
    assert_eq!(fs.read_file("/seed").unwrap(), b"0");
    let snaps = fs.snapshots().unwrap();
    assert_eq!(snaps.iter().map(|s| s.name.as_str()).collect::<Vec<_>>(), ["tiny", "big"]);
    assert_eq!(snaps[1].root, root_big);
    assert!(snaps[0].generation < snaps[1].generation);
    fs.rollback("big").unwrap();
    assert_eq!(tree_state(&mut fs), state_big);
    assert!(fs.scrub().unwrap().corrupt.is_empty());
}

#[test]
fn a_subtree_restore_rewinds_one_directory_only() {
    let mut fs = fresh(8192);
    fs.mkdir("/save").unwrap();
    fs.mkdir("/save/slots").unwrap();
    fs.mkdir("/other").unwrap();
    let keep = fs.write_file("/save/slots/one", &data(1, 9_000)).unwrap();
    fs.write_file("/save/gone-later", b"bye").unwrap();
    fs.write_file("/other/log", b"before").unwrap();
    fs.set_xattr(keep, "user.sig", b"v1").unwrap();
    let before = fs.tree_digest(None, "/save").unwrap();
    let other_before = fs.tree_digest(None, "/other").unwrap();
    fs.snapshot("ck").unwrap();
    assert_eq!(fs.tree_digest(Some("ck"), "/save").unwrap(), before);
    // Mutate inside and outside the scope (some of it uncommitted).
    fs.write_file("/save/slots/one", b"overwritten").unwrap();
    fs.write_file("/save/slots/new", b"new").unwrap();
    fs.mkdir("/save/newdir").unwrap();
    fs.write_file("/save/newdir/deep", &data(3, 20_000)).unwrap();
    fs.unlink("/save/gone-later").unwrap();
    fs.commit().unwrap();
    fs.write_file("/other/log", b"after").unwrap();
    fs.write_file("/save/slots/uncommitted", b"u").unwrap();
    let after = fs.tree_digest(None, "/save").unwrap();
    assert_ne!(after, before);
    let created = fs.lookup("/save/newdir/deep").unwrap();

    fs.restore_subtree("ck", "/save").unwrap();
    assert_eq!(fs.tree_digest(None, "/save").unwrap(), before);
    assert_eq!(fs.read_file("/save/slots/one").unwrap(), data(1, 9_000));
    assert_eq!(fs.read_file("/save/gone-later").unwrap(), b"bye");
    assert_eq!(fs.lookup("/save/slots/one").unwrap(), keep, "same object");
    assert_eq!(fs.get_xattr(keep, "user.sig").unwrap().value, b"v1", "attribute still verifies");
    assert_eq!(fs.lookup("/save/newdir"), Err(FsError::NotFound));
    assert_eq!(fs.stat_obj(created), Err(FsError::NotFound), "objects created since are gone");
    // Outside the scope, nothing went back (the uncommitted write included).
    assert_eq!(fs.read_file("/other/log").unwrap(), b"after");
    assert_ne!(fs.tree_digest(None, "/other").unwrap(), other_before);
    // Durable, consistent, and the freed data is collectable.
    let mut fs = remount(fs);
    assert_eq!(fs.tree_digest(None, "/save").unwrap(), before);
    assert_eq!(fs.stat("/save/slots/one").unwrap().digest, fs.tree_digest(None, "/save/slots/one").unwrap());
    assert!(fs.scrub().unwrap().corrupt.is_empty());
    fs.delete_snapshot("ck").unwrap();
    fs.gc().unwrap();
    assert_eq!(fs.read_file("/save/slots/one").unwrap(), data(1, 9_000));
    assert!(fs.scrub().unwrap().corrupt.is_empty());

    // Refusals: no snapshot, not a directory, recreated directory, missing.
    fs.snapshot("ck2").unwrap();
    assert_eq!(fs.restore_subtree("nope", "/save"), Err(FsError::NoSuchSnapshot));
    assert_eq!(fs.restore_subtree("ck2", "/save/slots/one"), Err(FsError::NotDir));
    fs.unlink("/other/log").unwrap();
    fs.unlink("/other").unwrap();
    fs.mkdir("/other").unwrap();
    assert_eq!(fs.restore_subtree("ck2", "/other"), Err(FsError::NotFound), "another object now");
    assert_eq!(fs.restore_subtree("ck2", "/missing"), Err(FsError::NotFound));
    // Digests ignore object numbers: an identical tree elsewhere matches.
    fs.mkdir("/a").unwrap();
    fs.mkdir("/b").unwrap();
    for d in ["/a", "/b"] {
        fs.write_file(&format!("{d}/x"), b"same").unwrap();
    }
    assert_eq!(fs.tree_digest(None, "/a").unwrap(), fs.tree_digest(None, "/b").unwrap());
    fs.write_file("/b/x", b"diff").unwrap();
    assert_ne!(fs.tree_digest(None, "/a").unwrap(), fs.tree_digest(None, "/b").unwrap());
}

#[test]
fn tree_digests_refuse_absurd_nesting() {
    let mut fs = fresh(8192);
    let mut path = String::new();
    for _ in 0..crate::MAX_TREE_DEPTH {
        path.push_str("/d");
        fs.mkdir(&path).unwrap();
    }
    assert!(fs.tree_digest(None, "/d").is_ok());
    assert_eq!(fs.tree_digest(None, "/"), Err(FsError::TooLarge));
}

#[test]
fn snapshots_keep_their_blocks_until_deleted() {
    let mut fs = fresh(2048);
    fs.write_file("/big", &data(4, 1 << 20)).unwrap();
    fs.snapshot("keep").unwrap();
    fs.unlink("/big").unwrap();
    fs.commit().unwrap();
    fs.write_file("/other", b"o").unwrap();
    fs.commit().unwrap();
    let r = fs.gc().unwrap();
    assert!(r.live >= 256, "the snapshot still holds the 1 MiB file: {r:?}");
    assert_eq!(fs.read_snapshot_file("keep", "/big").unwrap(), data(4, 1 << 20));
    fs.delete_snapshot("keep").unwrap();
    fs.write_file("/other", b"o2").unwrap();
    fs.commit().unwrap();
    let r = fs.gc().unwrap();
    assert!(r.freed >= 256 && r.live < 20, "{r:?}");
    assert_eq!(fs.snapshots().unwrap(), Vec::new());
}

// ----------------------------------------------------------------------
// Corruption detection
// ----------------------------------------------------------------------

#[test]
fn a_corrupt_extent_is_detected_on_read_and_by_scrub() {
    let mut fs = fresh(1024);
    let victim = fs.write_file("/victim", &data(6, 100_000)).unwrap();
    fs.write_file("/bystander", b"fine").unwrap();
    fs.commit().unwrap();
    let (block, blocks) = fs.locate(victim, 70_000).unwrap().unwrap();
    assert_eq!(blocks, 9, "second extent: 100000 - 65536 bytes");
    fs.device_mut().corrupt(block + 3, 11, 0x80);
    assert_eq!(fs.read_file("/victim"), Err(FsError::Corrupt { block }));
    let mut buf = [0u8; 100];
    assert_eq!(fs.read(victim, 0, &mut buf).unwrap(), 100, "the intact extent still reads");
    assert_eq!(fs.read(victim, 65_536, &mut buf), Err(FsError::Corrupt { block }));
    // Partial writes into the damaged extent refuse (no silent propagation).
    assert_eq!(fs.write(victim, 70_000, b"patch"), Err(FsError::Corrupt { block }));
    assert_eq!(fs.read_file("/bystander").unwrap(), b"fine");
    assert_eq!(fs.scrub().unwrap().corrupt, [block]);
    assert!(fs.stats().corrupt_detected >= 4);
    // Rewriting the file replaces the extent.
    fs.write_file("/victim", b"restored").unwrap();
    fs.commit().unwrap();
    assert_eq!(fs.read_file("/victim").unwrap(), b"restored");
}

#[test]
fn a_corrupt_node_is_detected_and_its_blocks_are_not_reused() {
    let mut fs = fresh(1024);
    for i in 0..400 {
        fs.write_file(&format!("/n{i}"), &data(i, 100)).unwrap();
    }
    fs.snapshot("good").unwrap();
    fs.write_file("/later", b"later").unwrap();
    fs.commit().unwrap();
    let root = fs.superblock().fs_root;
    assert!(root.level > 0);
    let mut disk = fs.unmount().unwrap();
    disk.corrupt(root.block, 2000, 0x04);
    let mut fs = AetherionFs::mount(disk, KEY).unwrap();
    assert_eq!(fs.info().used_blocks, fs.info().total_blocks, "nothing freed while metadata is unreadable");
    assert_eq!(fs.lookup("/n1"), Err(FsError::Corrupt { block: root.block }));
    assert!(fs.scrub().unwrap().corrupt.contains(&root.block));
    // The snapshot is intact: roll back past the damage.
    fs.rollback("good").unwrap();
    assert_eq!(fs.read_file("/n7").unwrap(), data(7, 100));
    assert_eq!(fs.stat("/later"), Err(FsError::NotFound));
    // Once no live root reaches the bad node, collection resumes.
    fs.rollback("good").unwrap();
    let r = fs.gc().unwrap();
    assert_eq!(r.unreadable, 0);
    assert!(r.freed > 0);
    fs.write_file("/later", b"again").unwrap();
    fs.commit().unwrap();
    let mut fs = remount(fs);
    assert!(fs.scrub().unwrap().corrupt.is_empty());
}

#[test]
fn a_corrupt_snapshot_extent_is_reported() {
    let mut fs = fresh(1024);
    let f = fs.write_file("/f", &data(8, 5000)).unwrap();
    fs.snapshot("s").unwrap();
    let (block, _) = fs.locate(f, 0).unwrap().unwrap();
    fs.write_file("/f", b"new").unwrap();
    fs.commit().unwrap();
    fs.device_mut().corrupt(block, 0, 0xFF);
    assert_eq!(fs.read_file("/f").unwrap(), b"new");
    assert_eq!(fs.read_snapshot_file("s", "/f"), Err(FsError::Corrupt { block }));
    assert_eq!(fs.scrub().unwrap().corrupt, [block]);
}

// ----------------------------------------------------------------------
// Deduplication and space
// ----------------------------------------------------------------------

#[test]
fn identical_extents_are_stored_once() {
    let mut fs = fresh(2048);
    let content = data(10, 256 * 1024);
    fs.write_file("/one", &content).unwrap();
    let s = fs.stats();
    fs.write_file("/two", &content).unwrap();
    let t = fs.stats();
    assert_eq!(t.extents_written, s.extents_written, "no new extents");
    assert_eq!(t.dedup_hits - s.dedup_hits, 4);
    let (a, b) = (fs.lookup("/one").unwrap(), fs.lookup("/two").unwrap());
    assert_eq!(fs.locate(a, 0).unwrap(), fs.locate(b, 0).unwrap());
    fs.commit().unwrap();
    // Dedup survives remount (the index is rebuilt by the mount-time GC).
    let mut fs = remount(fs);
    let s = fs.stats();
    fs.write_file("/three", &content).unwrap();
    assert_eq!(fs.stats().extents_written, s.extents_written);
    // Overwriting one copy leaves the other intact.
    let b = fs.lookup("/two").unwrap();
    fs.write(b, 0, b"X").unwrap();
    assert_eq!(fs.read_file("/one").unwrap(), content);
}

#[test]
fn garbage_is_collected_when_the_disk_fills() {
    // Room for three copies of the file (the committed one, the previous
    // generation's, the one being written) but not for sixty.
    let mut fs = fresh(300);
    for round in 0..60u64 {
        fs.write_file("/churn", &data(round, 300_000)).unwrap();
        fs.commit().unwrap();
    }
    assert!(fs.stats().gc_runs > 2);
    assert_eq!(fs.read_file("/churn").unwrap(), data(59, 300_000));
    // A file bigger than the disk fails cleanly and leaves the volume usable.
    assert_eq!(fs.write_file("/huge", &data(1, 1 << 20)), Err(FsError::NoSpace));
    assert_eq!(fs.stat("/huge"), Err(FsError::NotFound), "the failed change was discarded");
    assert_eq!(fs.read_file("/churn").unwrap(), data(59, 300_000));
    fs.write_file("/small", b"s").unwrap();
    fs.commit().unwrap();
}

// ----------------------------------------------------------------------
// Content-bound attributes
// ----------------------------------------------------------------------

#[test]
fn xattrs_are_bound_to_content_and_authenticated() {
    let mut fs = fresh(1024);
    let model = fs.write_file("/model.bin", &data(11, 80_000)).unwrap();
    let bound = fs.set_xattr(model, "ai.provenance", b"trainer=virtue-adapt").unwrap();
    fs.set_xattr(model, "ai.license", b"internal").unwrap();
    assert_eq!(bound, fs.stat_obj(model).unwrap().digest);
    let x = fs.get_xattr(model, "ai.provenance").unwrap();
    assert!(x.current);
    assert_eq!((x.value.as_slice(), x.bound), (&b"trainer=virtue-adapt"[..], bound));

    // Changing the content makes the attribute stale, not wrong.
    fs.write(model, 100, b"tamper").unwrap();
    let x = fs.get_xattr(model, "ai.provenance").unwrap();
    assert!(!x.current);
    assert_eq!(x.bound, bound);
    // Restoring the exact content makes it current again.
    fs.write_file("/model.bin", &data(11, 80_000)).unwrap();
    assert!(fs.get_xattr(model, "ai.provenance").unwrap().current);

    // Deterministic order, and it survives a remount.
    let names: Vec<String> = fs.list_xattrs(model).unwrap().into_iter().map(|x| x.name).collect();
    assert_eq!(names.len(), 2);
    let mut fs = remount(fs);
    let again: Vec<String> = fs.list_xattrs(model).unwrap().into_iter().map(|x| x.name).collect();
    assert_eq!(names, again);

    // Directories carry attributes too.
    fs.set_xattr(ROOT_OBJECT, "sys.role", b"root").unwrap();
    assert!(fs.get_xattr(ROOT_OBJECT, "sys.role").unwrap().current);

    // A value changed behind the MAC is detected; it can still be removed.
    fs.forge_xattr(model, "ai.license", b"public");
    assert_eq!(fs.get_xattr(model, "ai.license"), Err(FsError::Tampered));
    assert_eq!(fs.list_xattrs(model), Err(FsError::Tampered));
    fs.remove_xattr(model, "ai.license").unwrap();
    assert_eq!(fs.get_xattr(model, "ai.license"), Err(FsError::NotFound));
    assert_eq!(fs.set_xattr(model, "big", &[0; 1025]), Err(FsError::ValueTooLarge));
    assert_eq!(fs.set_xattr(model, "", b""), Err(FsError::BadName));

    // Under another volume key nothing verifies.
    let disk = fs.unmount().unwrap();
    let mut other = AetherionFs::mount(disk, [0x43; 32]).unwrap();
    assert_eq!(other.get_xattr(model, "ai.provenance"), Err(FsError::Tampered));
    // Removing the file removes its attributes.
    let mut fs = AetherionFs::mount(other.unmount().unwrap(), KEY).unwrap();
    fs.unlink("/model.bin").unwrap();
    assert_eq!(fs.get_xattr(model, "ai.provenance"), Err(FsError::NotFound));
}

#[test]
fn not_formatted_and_too_small() {
    let disk = MemDisk::new(64);
    assert_eq!(AetherionFs::mount(disk, KEY).err(), Some(FsError::NotFormatted));
    let mut tiny = MemDisk::new(8);
    assert_eq!(AetherionFs::format(&mut tiny, [0; 16]).err(), Some(FsError::TooSmall));
}

#[test]
fn modes_persist_survive_snapshots_and_leave_digests_alone() {
    let mut fs = fresh(512);
    fs.mkdir("/scope").unwrap();
    let f = fs.write_file("/scope/a", b"hello").unwrap();
    let d = fs.lookup("/scope").unwrap();
    // Never set: `None` (the personality then reports its defaults).
    assert_eq!(fs.stat("/scope/a").unwrap().mode, None);
    assert_eq!(fs.stat("/").unwrap().mode, None);
    let before = fs.tree_digest(None, "/scope").unwrap();
    fs.snapshot("before").unwrap();
    // Only the permission bits are kept (chmod(2) ignores the rest).
    fs.set_mode(f, 0o170_640).unwrap();
    fs.set_mode(d, 0o1777).unwrap();
    assert_eq!(fs.stat("/scope/a").unwrap().mode, Some(0o640));
    assert_eq!(fs.stat("/scope").unwrap().mode, Some(0o1777));
    // Metadata, not content: the tree digest does not move.
    assert_eq!(fs.tree_digest(None, "/scope").unwrap(), before);
    // Durable across a commit and a remount.
    fs.commit().unwrap();
    let mut fs = remount(fs);
    assert_eq!(fs.stat("/scope/a").unwrap().mode, Some(0o640));
    assert_eq!(fs.stat("/scope").unwrap().mode, Some(0o1777));
    // A subtree restore brings the snapshot's (unset) modes back.
    fs.restore_subtree("before", "/scope").unwrap();
    assert_eq!(fs.stat("/scope/a").unwrap().mode, None);
    assert_eq!(fs.stat("/scope").unwrap().mode, None);
    assert_eq!(fs.set_mode(9999, 0o600), Err(FsError::NotFound));
    fs.scrub().unwrap();
}

/// A fixed wall clock (Unix nanoseconds).
fn clock() -> u64 {
    1_800_000_000_123_456_789
}

/// The format version of the newest commit's superblock on `fs`'s device.
fn newest_version(fs: &mut AetherionFs<MemDisk>) -> u32 {
    let sb = fs.superblock();
    let mut b = alloc::vec![0u8; crate::block::BLOCK_SIZE];
    fs.device_mut().read_blocks(sb.slot(), &mut b).unwrap();
    u32::from_le_bytes(b[8..12].try_into().unwrap())
}

#[test]
fn mtimes_need_a_clock_upgrade_the_format_once_and_leave_digests_alone() {
    use crate::format::{FEATURE_MTIME, VERSION, VERSION_FEATURES};
    let mut fs = fresh(512);
    fs.mkdir("/scope").unwrap();
    fs.write_file("/scope/a", b"hello").unwrap();
    fs.commit().unwrap();
    // No clock: nothing is stamped and the volume stays version 1 (a v4.1
    // kernel still mounts it).
    assert_eq!(fs.stat("/scope/a").unwrap().mtime, 0);
    assert_eq!((fs.features(), newest_version(&mut fs)), (0, VERSION));
    let before = fs.tree_digest(None, "/scope").unwrap();
    fs.snapshot("before").unwrap();
    // With a clock, a write stamps the file, a create its directory.
    fs.set_clock(clock);
    fs.write_file("/scope/a", b"hello!").unwrap();
    fs.write_file("/scope/b", b"").unwrap();
    assert_eq!(fs.stat("/scope/a").unwrap().mtime, clock());
    assert_eq!(fs.stat("/scope").unwrap().mtime, clock());
    assert_eq!(fs.features(), FEATURE_MTIME);
    fs.commit().unwrap();
    assert_eq!(newest_version(&mut fs), VERSION_FEATURES);
    // set_mtime is metadata: the content digest of an unchanged tree stays.
    fs.restore_subtree("before", "/scope").unwrap();
    assert_eq!(fs.tree_digest(None, "/scope").unwrap(), before);
    let f2 = fs.lookup("/scope/a").unwrap();
    fs.set_mtime(f2, 5).unwrap();
    assert_eq!(fs.tree_digest(None, "/scope").unwrap(), before);
    assert_eq!(fs.stat("/scope/a").unwrap().mtime, 5);
    // Durable; the feature never goes away, even back at mtime 0.
    fs.set_mtime(f2, 0).unwrap();
    let mut fs = remount(fs);
    assert_eq!(fs.stat("/scope/a").unwrap().mtime, 0);
    assert_eq!(fs.features(), FEATURE_MTIME);
    assert_eq!(fs.set_mtime(9999, 1), Err(FsError::NotFound));
    fs.scrub().unwrap();
}

#[test]
fn symlinks_walk_like_linux_and_upgrade_the_format() {
    use crate::Walked;
    use crate::format::{FEATURE_SYMLINK, VERSION_FEATURES};
    let mut fs = fresh(1024);
    fs.mkdir("/usr").unwrap();
    fs.mkdir("/usr/lib").unwrap();
    fs.write_file("/usr/lib/libc.so", b"elf").unwrap();
    fs.mkdir("/lib").unwrap();
    fs.commit().unwrap();
    assert_eq!(fs.features(), 0, "no link yet");
    // Relative and absolute targets; a link to a directory.
    fs.symlink("/lib/ld.so", "../usr/lib/libc.so").unwrap();
    fs.symlink("/lib/abs", "/usr/lib/libc.so").unwrap();
    fs.symlink("/ulib", "usr/lib").unwrap();
    fs.symlink("/dangling", "/nowhere/at/all").unwrap();
    fs.symlink("/loop1", "loop2").unwrap();
    fs.symlink("/loop2", "/loop1").unwrap();
    fs.symlink("/procself", "/proc/self/exe").unwrap();
    assert_eq!(fs.features(), FEATURE_SYMLINK);
    assert_eq!(fs.symlink("/lib/ld.so", "x"), Err(FsError::Exists));
    assert_eq!(fs.symlink("/lib/empty", ""), Err(FsError::NotFound));
    assert_eq!(fs.symlink("/lib/long", &"a".repeat(4096)), Err(FsError::NameTooLong));
    let long = "b/".repeat(2047) + "c"; // 4095 bytes, four records
    fs.symlink("/lib/long", &long).unwrap();
    assert_eq!(fs.readlink("/lib/long").unwrap(), long);
    assert_eq!(fs.readlink("/lib/ld.so").unwrap(), "../usr/lib/libc.so");
    assert_eq!(fs.readlink("/usr/lib/libc.so"), Err(FsError::BadName), "not a link: EINVAL");
    let st = fs.stat("/lib/ld.so").unwrap();
    assert_eq!((st.kind, st.size), (ObjectKind::Symlink, 18));
    let ld = st.obj;
    let libc = fs.lookup("/usr/lib/libc.so").unwrap();

    let mounts = |n: &str| n == "proc" || n == "dev";
    let walk = |fs: &mut AetherionFs<MemDisk>, p: &str, follow: bool| {
        let mut hops = 0;
        fs.walk(p, follow, &mounts, &mut hops).map(|w| (w, hops))
    };
    let here = |p: &str, f: Option<(u64, ObjectKind)>| Walked::Here { path: p.into(), found: f };
    assert_eq!(
        walk(&mut fs, "/lib/ld.so", true).unwrap(),
        (here("/usr/lib/libc.so", Some((libc, ObjectKind::File))), 1)
    );
    assert_eq!(walk(&mut fs, "/lib/abs", true).unwrap().0, here("/usr/lib/libc.so", Some((libc, ObjectKind::File))));
    assert_eq!(walk(&mut fs, "/lib/ld.so", false).unwrap(), (here("/lib/ld.so", Some((ld, ObjectKind::Symlink))), 0));
    // `..` after a link is the parent of its target, not of the link.
    let usr = fs.lookup("/usr").unwrap();
    assert_eq!(walk(&mut fs, "/ulib/..", false).unwrap().0, here("/usr", Some((usr, ObjectKind::Dir))));
    assert_eq!(
        walk(&mut fs, "/ulib/./libc.so", false).unwrap().0,
        here("/usr/lib/libc.so", Some((libc, ObjectKind::File)))
    );
    // A trailing slash follows a last link.
    let lib = fs.lookup("/usr/lib").unwrap();
    assert_eq!(walk(&mut fs, "/ulib/", false).unwrap().0, here("/usr/lib", Some((lib, ObjectKind::Dir))));
    // A missing last component is reported with its canonical parent (a
    // create target), through a link too; a missing middle one is NotFound.
    assert_eq!(walk(&mut fs, "/ulib/new", true).unwrap().0, here("/usr/lib/new", None));
    assert_eq!(
        walk(&mut fs, "/dangling", false).unwrap().0,
        here("/dangling", Some((fs.lookup("/dangling").unwrap(), ObjectKind::Symlink)))
    );
    assert_eq!(walk(&mut fs, "/dangling", true), Err(FsError::NotFound));
    assert_eq!(walk(&mut fs, "/usr/lib/libc.so/x", true), Err(FsError::NotDir));
    assert_eq!(walk(&mut fs, "/usr/lib/libc.so/..", true), Err(FsError::NotDir));
    // Loops: ELOOP after 40 hops.
    assert_eq!(walk(&mut fs, "/loop1", true), Err(FsError::Loop));
    assert_eq!(walk(&mut fs, "/loop1", false).unwrap().1, 0, "not followed");
    // Mount points end the walk, also through a link and after `..`.
    assert_eq!(walk(&mut fs, "/procself", true).unwrap().0, Walked::Mount { path: "/proc/self/exe".into() });
    assert_eq!(walk(&mut fs, "/usr/../dev/null", true).unwrap().0, Walked::Mount { path: "/dev/null".into() });
    assert_eq!(walk(&mut fs, "/usr/dev", true).unwrap().0, here("/usr/dev", None), "only at the top");
    assert_eq!(walk(&mut fs, "/", true).unwrap().0, here("/", Some((ROOT_OBJECT, ObjectKind::Dir))));
    assert_eq!(walk(&mut fs, "/..", true).unwrap().0, here("/", Some((ROOT_OBJECT, ObjectKind::Dir))));

    // Mounted below the global root (`/data`): no mount points, and an
    // absolute target or `..` at the root escapes with the rest of the path.
    let nested = |fs: &mut AetherionFs<MemDisk>, p: &str, follow: bool| {
        let mut hops = 0;
        fs.walk_nested(p, follow, &mut hops).map(|w| (w, hops))
    };
    let esc = |p: &str| Walked::Escape { path: p.into() };
    assert_eq!(
        nested(&mut fs, "/lib/ld.so", true).unwrap().0,
        here("/usr/lib/libc.so", Some((libc, ObjectKind::File)))
    );
    assert_eq!(nested(&mut fs, "/lib/abs", true).unwrap(), (esc("/usr/lib/libc.so"), 1));
    assert_eq!(
        nested(&mut fs, "/lib/abs", false).unwrap().0,
        here("/lib/abs", Some((fs.lookup("/lib/abs").unwrap(), ObjectKind::Symlink)))
    );
    assert_eq!(nested(&mut fs, "/..", true).unwrap().0, esc("/"));
    assert_eq!(nested(&mut fs, "/usr/../../etc/./x/", true).unwrap().0, esc("/etc/./x/"));
    assert_eq!(nested(&mut fs, "/procself", true).unwrap(), (esc("/proc/self/exe"), 1));
    assert_eq!(nested(&mut fs, "/usr/lib", true).unwrap().0, here("/usr/lib", Some((lib, ObjectKind::Dir))));

    // A link is not a file: no data access through it.
    assert_eq!(fs.read(ld, 0, &mut [0; 4]), Err(FsError::Loop));
    assert_eq!(fs.readdir("/lib").unwrap().iter().find(|e| e.name == "ld.so").unwrap().kind, ObjectKind::Symlink);

    // Durable; the format is version 2 with the feature.
    fs.commit().unwrap();
    assert_eq!(newest_version(&mut fs), VERSION_FEATURES);
    let mut fs = remount(fs);
    assert_eq!(fs.features(), FEATURE_SYMLINK);
    assert_eq!(fs.readlink("/lib/abs").unwrap(), "/usr/lib/libc.so");

    // Snapshots and subtree restores carry links as links; the subtree
    // digest covers the target.
    let d0 = fs.tree_digest(None, "/lib").unwrap();
    fs.snapshot("s").unwrap();
    fs.unlink("/lib/ld.so").unwrap();
    fs.symlink("/lib/abs2", "/x").unwrap();
    fs.rename("/lib/abs", "/lib/abs3", false, false).unwrap();
    assert_eq!(fs.readlink("/lib/abs3").unwrap(), "/usr/lib/libc.so", "rename moves the link itself");
    assert_ne!(fs.tree_digest(None, "/lib").unwrap(), d0);
    fs.restore_subtree("s", "/lib").unwrap();
    assert_eq!(fs.tree_digest(None, "/lib").unwrap(), d0);
    assert_eq!(fs.readlink("/lib/ld.so").unwrap(), "../usr/lib/libc.so");
    assert_eq!(fs.lookup("/lib/abs2"), Err(FsError::NotFound));
    // A link replaces a file and back; never a directory.
    fs.write_file("/lib/plain", b"x").unwrap();
    assert_eq!(fs.rename("/lib/ld.so", "/usr", false, false), Err(FsError::IsDir));
    fs.rename("/lib/ld.so", "/lib/plain", false, false).unwrap();
    assert_eq!(fs.readlink("/lib/plain").unwrap(), "../usr/lib/libc.so");
    fs.unlink("/lib/plain").unwrap();
    fs.commit().unwrap();
    fs.gc().unwrap();
    fs.scrub().unwrap();
}

// ----------------------------------------------------------------------
// Encryption at rest (format version 3)
// ----------------------------------------------------------------------

const VK: [u8; 32] = [0x5a; 32];
const PASS: &[u8] = b"correct horse battery staple";
/// Cheap Argon2id for tests (the cost is the header's, checked elsewhere).
const CHEAP: crate::crypt::Params = crate::crypt::Params { m_kib: 64, t: 1, p: 1 };

fn fresh_encrypted(blocks: u64) -> AetherionFs<MemDisk> {
    let mut disk = MemDisk::new(blocks);
    AetherionFs::format_encrypted(&mut disk, [7; 16], &VK, PASS, CHEAP, [3; 16], &mut || {}).unwrap();
    open_encrypted(disk)
}

fn open_encrypted(mut disk: MemDisk) -> AetherionFs<MemDisk> {
    let vk = AetherionFs::unlock(&mut disk, PASS, &mut || {}).unwrap();
    AetherionFs::mount_unlocked(disk, &vk).unwrap()
}

/// Whether `needle` appears anywhere on the disk.
fn on_disk(disk: &MemDisk, needle: &[u8]) -> bool {
    (0..disk.block_count()).any(|b| disk.block(b).windows(needle.len()).any(|w| w == needle))
}

#[test]
fn encrypted_volume_round_trips_and_shows_no_plaintext() {
    let mut fs = fresh_encrypted(512);
    assert!(fs.encrypted());
    let secret = b"the treasure is under the third oak tree, forty paces north";
    let mut big = data(11, 200 * 1024);
    big[..secret.len()].copy_from_slice(secret);
    fs.mkdir("/notes").unwrap();
    fs.write_file("/notes/secret.txt", secret).unwrap();
    fs.write_file("/notes/big.bin", &big).unwrap();
    fs.symlink("/notes/link", "secret.txt").unwrap();
    // Enough entries for inner nodes (wide pointers: fewer children).
    for i in 0..300 {
        fs.write_file(&format!("/notes/f{i}"), &data(i, 100)).unwrap();
    }
    let before = tree_state(&mut fs);
    let disk = fs.unmount().unwrap();
    assert!(!on_disk(&disk, secret), "plaintext on disk");
    assert!(!on_disk(&disk, b"secret.txt"), "a name on disk");
    assert!(!on_disk(&disk, &VK), "the volume key on disk");
    // A plain mount is refused, not attempted.
    assert_eq!(AetherionFs::mount(disk.clone(), KEY).err(), Some(FsError::Locked));
    let mut fs = open_encrypted(disk);
    assert_eq!(tree_state(&mut fs), before);
    assert!(fs.tree_shape().unwrap().depth >= 2);
    assert_eq!(fs.scrub().unwrap().corrupt, Vec::<u64>::new());
    assert_eq!(fs.superblock().features & crate::format::FEATURE_ENCRYPTED, crate::format::FEATURE_ENCRYPTED);
}

#[test]
fn wrong_passphrase_and_bad_lock_headers_are_refused() {
    let mut fs = fresh_encrypted(128);
    fs.write_file("/a", b"x").unwrap();
    let mut disk = fs.unmount().unwrap();
    assert_eq!(AetherionFs::unlock(&mut disk, b"wrong", &mut || {}).err(), Some(FsError::WrongKey));
    assert_eq!(AetherionFs::unlock(&mut disk, b"", &mut || {}).err(), Some(FsError::WrongKey));
    let long = alloc::vec![b'a'; crate::crypt::MAX_PASSPHRASE + 1];
    assert_eq!(AetherionFs::unlock(&mut disk, &long, &mut || {}).err(), Some(FsError::LockParams));
    // Argon2id runs: every segment calls back.
    let mut calls = 0;
    AetherionFs::unlock(&mut disk, PASS, &mut || calls += 1).unwrap();
    assert!(calls >= 4);
    // A plain volume has nothing to unlock.
    let mut plain = MemDisk::new(64);
    AetherionFs::format(&mut plain, [1; 16]).unwrap();
    assert_eq!(AetherionFs::unlock(&mut plain, PASS, &mut || {}).err(), Some(FsError::NotFormatted));
    assert!(AetherionFs::lock_headers(&mut plain).unwrap().is_empty());

    // The lock header's layout: magic, m, t, p, salt, wrapped, mac.
    let (_, lock) = AetherionFs::lock_headers(&mut disk).unwrap()[0];
    let gen_slot = |d: &MemDisk| {
        (0..2)
            .map(|s| (s, crate::format::Superblock::peek_lock(&d.block(s))))
            .filter(|x| x.1.is_some())
            .collect::<Vec<_>>()
    };
    assert_eq!(gen_slot(&disk).len(), 2);
    let lock_at = |d: &MemDisk, slot: u64| d.block(slot).windows(4).position(|w| w == b"PLK1").unwrap();
    // A flipped bit in the wrapped key or the salt (both slots): WrongKey.
    for field in [16usize, 4 + 12 + 16 + 3] {
        let mut d = disk.clone();
        for slot in 0..2 {
            let at = lock_at(&d, slot) + field;
            d.corrupt(slot, at, 0x01);
        }
        assert_eq!(AetherionFs::unlock(&mut d, PASS, &mut || {}).err(), Some(FsError::WrongKey), "field {field}");
    }
    // A cost over the caps is refused before any work.
    let mut d = disk.clone();
    for slot in 0..2 {
        let at = lock_at(&d, slot) + 4;
        let mut b = d.block(slot);
        b[at..at + 4].copy_from_slice(&(crate::crypt::MAX_M_KIB + 1).to_le_bytes());
        d.write_blocks(slot, &b).unwrap();
    }
    let mut calls = 0;
    assert_eq!(AetherionFs::unlock(&mut d, PASS, &mut || calls += 1).err(), Some(FsError::LockParams));
    assert_eq!(calls, 0);
    assert!(lock.m_kib == CHEAP.m_kib && lock.t == CHEAP.t && lock.p == CHEAP.p);
    // The older slot's header damaged: the newest unlocks and mounts.
    let peek = |d: &MemDisk, s| crate::format::Superblock::peek_lock(&d.block(s)).unwrap().0;
    let older = if peek(&disk, 0) < peek(&disk, 1) { 0 } else { 1 };
    let mut d = disk.clone();
    let at = lock_at(&d, older) + 40;
    d.corrupt(older, at, 0x80);
    let vk = AetherionFs::unlock(&mut d, PASS, &mut || {}).unwrap();
    let mut fs = AetherionFs::mount_unlocked(d, &vk).unwrap();
    assert_eq!(fs.read_file("/a").unwrap(), b"x");
}

#[test]
fn encrypted_tampering_is_detected() {
    let mut fs = fresh_encrypted(256);
    let content = data(5, 70 * 1024);
    let obj = fs.write_file("/f", &content).unwrap();
    fs.commit().unwrap();
    let (block, _) = fs.locate(obj, 0).unwrap().unwrap();
    let root = fs.superblock().fs_root.block;
    let disk = fs.unmount().unwrap();

    // A ciphertext bit of an extent: the read fails, nothing else does.
    let mut d = disk.clone();
    d.corrupt(block, 100, 0x04);
    let mut fs = open_encrypted(d);
    assert_eq!(fs.read_file("/f").err(), Some(FsError::Corrupt { block }));
    assert!(fs.stats().corrupt_detected >= 1);

    // A bit of the root node: nothing under it reads.
    let mut d = disk.clone();
    d.corrupt(root, 7, 0x01);
    let vk = AetherionFs::unlock(&mut d, PASS, &mut || {}).unwrap();
    let mut fs = AetherionFs::mount_unlocked(d, &vk).unwrap();
    assert!(fs.read_file("/f").is_err());

    // An extent copied to another file's place (a valid ciphertext at the
    // wrong block) fails its MAC, which binds the block number.
    let mut fs = open_encrypted(disk.clone());
    let other = fs.write_file("/g", &data(6, 70 * 1024)).unwrap();
    fs.commit().unwrap();
    let (gb, _) = fs.locate(other, 0).unwrap().unwrap();
    let mut d = fs.unmount().unwrap();
    for i in 0..16 {
        let b = d.block(block + i);
        d.write_blocks(gb + i, &b).unwrap();
    }
    let mut fs = open_encrypted(d);
    assert_eq!(fs.read_file("/f").unwrap(), content);
    assert_eq!(fs.read_file("/g").err(), Some(FsError::Corrupt { block: gb }));

    // Both superblocks' MACs: nothing mounts; one: the other slot does.
    let vk = AetherionFs::unlock(&mut disk.clone(), PASS, &mut || {}).unwrap();
    let mut d = disk.clone();
    d.corrupt(0, 30, 0x01);
    d.corrupt(1, 30, 0x01);
    assert!(AetherionFs::mount_unlocked(d, &vk).is_err());
    let newest = disk.clone();
    let slot = crate::format::Superblock::peek_lock(&newest.block(0))
        .unwrap()
        .0
        .max(crate::format::Superblock::peek_lock(&newest.block(1)).unwrap().0)
        % 2;
    let mut d = disk.clone();
    d.corrupt(slot, 30, 0x01);
    let mut fs = AetherionFs::mount_unlocked(d, &vk).unwrap();
    assert!(fs.info().generation < AetherionFs::mount_unlocked(disk.clone(), &vk).unwrap().info().generation);
    let _ = fs.readdir("/").unwrap();

    // A plain superblock written over a slot (a downgrade) is never
    // mounted by the unlocked mount, and the plain mount says Locked.
    let mut plain = MemDisk::new(256);
    AetherionFs::format(&mut plain, [7; 16]).unwrap();
    let mut d = disk.clone();
    let other = 1 - slot;
    d.write_blocks(other, &plain.block(other)).unwrap();
    assert_eq!(AetherionFs::mount(d.clone(), KEY).err(), Some(FsError::Locked));
    let fs = AetherionFs::mount_unlocked(d, &vk).unwrap();
    assert!(fs.superblock().encrypted());

    // A different key (another volume's) mounts nothing.
    let wrong = crate::crypt::Key32::new([1; 32]);
    assert_eq!(AetherionFs::mount_unlocked(disk, &wrong).err(), Some(FsError::NotFormatted));
}

#[test]
fn encrypted_dedup_snapshots_gc_and_xattrs() {
    let mut fs = fresh_encrypted(1024);
    let content = data(9, 3 * 64 * 1024);
    fs.write_file("/a", &content).unwrap();
    let hits = fs.stats().dedup_hits;
    fs.write_file("/b", &content).unwrap();
    assert_eq!(fs.stats().dedup_hits, hits + 3, "identical extents shared");
    fs.commit().unwrap();
    let da = fs.stat("/a").unwrap();
    let db = fs.stat("/b").unwrap();
    assert_eq!(da.digest, db.digest, "file digests from content ids");
    let obj = fs.lookup("/a").unwrap();
    fs.set_xattr(obj, "user.tag", b"v").unwrap();
    fs.snapshot("s1").unwrap();
    fs.write_file("/a", b"changed").unwrap();
    fs.unlink("/b").unwrap();
    fs.commit().unwrap();
    assert_eq!(fs.read_snapshot_file("s1", "/a").unwrap(), content);
    let before = fs.tree_digest(Some("s1"), "/").unwrap();
    fs.rollback("s1").unwrap();
    assert_eq!(fs.tree_digest(None, "/").unwrap(), before);
    assert_eq!(fs.read_file("/b").unwrap(), content);
    fs.delete_snapshot("s1").unwrap();
    fs.commit().unwrap();
    fs.gc().unwrap();
    // The attribute verifies after a remount with the unlocked key (no
    // machine key involved: the stick works anywhere).
    let mut fs = open_encrypted(fs.unmount().unwrap());
    let obj = fs.lookup("/a").unwrap();
    assert_eq!(fs.get_xattr(obj, "user.tag").unwrap().value, b"v");
    // Rewriting the same content after a gc still deduplicates.
    let hits = fs.stats().dedup_hits;
    fs.write_file("/c", &content).unwrap();
    assert_eq!(fs.stats().dedup_hits, hits + 3);
    assert_eq!(fs.scrub().unwrap().corrupt, Vec::<u64>::new());
}

#[test]
fn equal_plaintexts_differ_across_volumes() {
    // The tag key is the volume's: the same block on two volumes gives
    // two ciphertexts (no cross-volume dedup oracle).
    let mut a = MemDisk::new(128);
    let mut b = MemDisk::new(128);
    AetherionFs::format_encrypted(&mut a, [7; 16], &VK, PASS, CHEAP, [3; 16], &mut || {}).unwrap();
    AetherionFs::format_encrypted(&mut b, [7; 16], &[0x5b; 32], PASS, CHEAP, [3; 16], &mut || {}).unwrap();
    let blk = data(1, 4096);
    let mut fa = open_encrypted(a);
    let mut fb = open_encrypted(b);
    let oa = fa.write_file("/x", &blk).unwrap();
    let ob = fb.write_file("/x", &blk).unwrap();
    fa.commit().unwrap();
    fb.commit().unwrap();
    let (ba, _) = fa.locate(oa, 0).unwrap().unwrap();
    let (bb, _) = fb.locate(ob, 0).unwrap().unwrap();
    assert_ne!(fa.device().block(ba), fb.device().block(bb));
    assert_ne!(fa.device().block(ba), blk);
}

// ----------------------------------------------------------------------
// Hard links
// ----------------------------------------------------------------------

/// Every file or link's stored link count equals the entries naming it.
fn assert_link_counts<D: BlockDevice>(fs: &mut AetherionFs<D>) {
    let mut names = alloc::collections::BTreeMap::<u64, u32>::new();
    let mut dirs = alloc::vec![String::from("/")];
    while let Some(d) = dirs.pop() {
        for e in fs.readdir(&d).unwrap() {
            let p = if d == "/" { format!("/{}", e.name) } else { format!("{d}/{}", e.name) };
            match e.kind {
                ObjectKind::Dir => dirs.push(p),
                _ => *names.entry(e.obj).or_insert(0) += 1,
            }
        }
    }
    for (obj, n) in names {
        assert_eq!(fs.stat_obj(obj).unwrap().nlink, n, "object {obj}");
    }
}

#[test]
fn hard_links_share_one_object_and_upgrade_the_format() {
    use crate::format::{FEATURE_HARDLINK, VERSION_FEATURES};
    let mut fs = fresh(2048);
    fs.mkdir("/a").unwrap();
    fs.mkdir("/b").unwrap();
    let f = fs.write_file("/a/f", &data(7, 70_000)).unwrap();
    fs.commit().unwrap();
    assert_eq!(fs.features(), 0);
    assert_eq!(fs.stat("/a/f").unwrap().nlink, 1);
    assert_eq!(fs.link("/a/f", "/b/g").unwrap(), f);
    assert_eq!(fs.features(), FEATURE_HARDLINK);
    let (sa, sb) = (fs.stat("/a/f").unwrap(), fs.stat("/b/g").unwrap());
    assert_eq!((sa.obj, sa.nlink, sb.obj, sb.nlink), (f, 2, f, 2), "one object, two names");
    assert_eq!(fs.readdir("/b").unwrap()[0].obj, f);
    // A write through one name is seen through the other.
    fs.write(f, 0, b"shared").unwrap();
    assert_eq!(&fs.read_file("/b/g").unwrap()[..6], b"shared");
    fs.link("/b/g", "/b/h").unwrap();
    assert_eq!(fs.stat("/a/f").unwrap().nlink, 3);
    assert_link_counts(&mut fs);
    // Refusals.
    assert_eq!(fs.link("/a", "/b/dir"), Err(FsError::IsDir));
    assert_eq!(fs.link("/a/f", "/b/h"), Err(FsError::Exists));
    assert_eq!(fs.link("/a/missing", "/b/x"), Err(FsError::NotFound));
    assert_eq!(fs.link("/a/f", "/nowhere/x"), Err(FsError::NotFound));
    assert_eq!(fs.link("/a/f", "/a/f/x"), Err(FsError::NotDir));
    assert_eq!(FsError::TooManyLinks.errno(), -31);
    assert_eq!(FsError::CrossLinked.errno(), -18);
    // A symbolic link is linked itself, never its target.
    fs.symlink("/a/sl", "f").unwrap();
    let sl = fs.link("/a/sl", "/b/sl2").unwrap();
    assert_eq!(fs.stat("/b/sl2").unwrap().kind, ObjectKind::Symlink);
    assert_eq!((fs.readlink("/b/sl2").unwrap(), fs.stat_obj(sl).unwrap().nlink), (String::from("f"), 2));
    // Durable: the next superblock is version 2 with the feature.
    fs.commit().unwrap();
    let mut fs = remount(fs);
    assert_eq!(fs.superblock().features & FEATURE_HARDLINK, FEATURE_HARDLINK);
    let raw = fs.device().clone();
    let slot = fs.superblock().generation % 2;
    assert_eq!(&raw.block(slot)[8..12], &VERSION_FEATURES.to_le_bytes(), "older readers refuse it");
    assert_eq!(fs.stat("/b/h").unwrap().nlink, 3);
    assert_link_counts(&mut fs);

    // Removing names: the object stays until the last one goes.
    fs.unlink("/a/f").unwrap();
    assert_eq!((fs.stat("/b/g").unwrap().nlink, fs.stat("/b/h").unwrap().obj), (2, f));
    assert_eq!(&fs.read_file("/b/h").unwrap()[..6], b"shared");
    // Renaming one name onto another of the same object does nothing.
    fs.rename("/b/g", "/b/h", false, false).unwrap();
    assert_eq!((fs.stat("/b/g").unwrap().nlink, fs.stat("/b/h").unwrap().nlink), (2, 2));
    // Renaming another file over a name drops only that name.
    fs.write_file("/b/other", b"other").unwrap();
    fs.rename("/b/other", "/b/g", false, false).unwrap();
    assert_eq!(fs.read_file("/b/g").unwrap(), b"other");
    let st = fs.stat("/b/h").unwrap();
    assert_eq!((st.obj, st.nlink), (f, 1));
    assert_link_counts(&mut fs);
    fs.unlink("/b/h").unwrap();
    assert_eq!(fs.stat_obj(f), Err(FsError::NotFound), "gone with its last name");
    fs.unlink("/b/sl2").unwrap();
    assert_eq!((fs.readlink("/a/sl").unwrap(), fs.stat_obj(sl).unwrap().nlink), (String::from("f"), 1));
    fs.commit().unwrap();
    // Its extents are collectable; the volume verifies.
    let mut fs = remount(fs);
    fs.gc().unwrap();
    assert!(fs.scrub().unwrap().corrupt.is_empty());
    assert_link_counts(&mut fs);
}

#[test]
fn a_file_reaches_the_link_limit() {
    let mut fs = fresh(8192);
    fs.mkdir("/d").unwrap();
    fs.write_file("/d/f", b"x").unwrap();
    for i in 1..crate::format::MAX_LINKS {
        fs.link("/d/f", &format!("/d/{i}")).unwrap();
    }
    assert_eq!(fs.stat("/d/f").unwrap().nlink, crate::format::MAX_LINKS);
    assert_eq!(fs.link("/d/f", "/d/one-more"), Err(FsError::TooManyLinks));
    fs.unlink("/d/1").unwrap();
    fs.link("/d/f", "/d/one-more").unwrap();
}

#[test]
fn a_subtree_restore_keeps_names_outside_and_never_changes_their_files() {
    let mut fs = fresh(4096);
    for d in ["/s", "/out"] {
        fs.mkdir(d).unwrap();
    }
    let inside = fs.write_file("/s/a", b"inside").unwrap();
    fs.link("/s/a", "/s/b").unwrap();
    let shared = fs.write_file("/s/shared", b"shared v1").unwrap();
    fs.link("/s/shared", "/out/shared").unwrap();
    let later = fs.write_file("/s/later", b"later").unwrap();
    let before = fs.tree_digest(None, "/s").unwrap();
    fs.snapshot("ck").unwrap();

    // Links within the subtree come back as links; a file shared with
    // /out comes back too while it is unchanged.
    fs.unlink("/s/b").unwrap();
    fs.write_file("/s/a", b"changed").unwrap();
    fs.unlink("/s/shared").unwrap();
    // Linked out of the subtree after the snapshot, then its inside name
    // removed: it stays in /out and comes back inside as well.
    fs.link("/s/later", "/out/later").unwrap();
    fs.unlink("/s/later").unwrap();
    // Created since and linked out: its inside name goes, the file stays.
    let fresh_obj = fs.write_file("/s/new", b"new").unwrap();
    fs.link("/s/new", "/out/new").unwrap();
    fs.commit().unwrap();
    fs.restore_subtree("ck", "/s").unwrap();
    assert_eq!(fs.tree_digest(None, "/s").unwrap(), before);
    assert_eq!((fs.lookup("/s/a").unwrap(), fs.lookup("/s/b").unwrap()), (inside, inside));
    assert_eq!((fs.read_file("/s/b").unwrap(), fs.stat("/s/a").unwrap().nlink), (b"inside".to_vec(), 2));
    assert_eq!((fs.stat("/out/shared").unwrap().obj, fs.stat("/s/shared").unwrap().nlink), (shared, 2));
    assert_eq!((fs.stat("/out/later").unwrap().obj, fs.stat("/s/later").unwrap().nlink), (later, 2));
    assert_eq!(fs.lookup("/s/new"), Err(FsError::NotFound));
    let st = fs.stat("/out/new").unwrap();
    assert_eq!((st.obj, st.nlink, fs.read_file("/out/new").unwrap()), (fresh_obj, 1, b"new".to_vec()));
    assert_link_counts(&mut fs);

    // A shared file changed since (through its outside name): restoring
    // would change /out/shared, so nothing is restored.
    fs.snapshot("ck2").unwrap();
    fs.write_file("/out/shared", b"shared v2").unwrap();
    fs.write_file("/s/a", b"changed again").unwrap();
    fs.commit().unwrap();
    let live = tree_state(&mut fs);
    assert_eq!(fs.restore_subtree("ck2", "/s"), Err(FsError::CrossLinked));
    assert_eq!(tree_state(&mut fs), live, "nothing changed");
    // Once the outside name is gone, the subtree restores alone.
    fs.unlink("/out/shared").unwrap();
    fs.commit().unwrap();
    fs.restore_subtree("ck2", "/s").unwrap();
    assert_eq!(fs.read_file("/s/shared").unwrap(), b"shared v1");
    assert_eq!(fs.read_file("/s/a").unwrap(), b"inside");
    assert_eq!(fs.lookup("/out/shared"), Err(FsError::NotFound), "outside stays as it is");
    assert_eq!(fs.stat("/s/shared").unwrap().nlink, 1);
    assert_link_counts(&mut fs);
    let mut fs = remount(fs);
    assert!(fs.scrub().unwrap().corrupt.is_empty());
    assert_link_counts(&mut fs);
}

// ----------------------------------------------------------------------
// Orphans: open, unlinked files (PUI-48)
// ----------------------------------------------------------------------

fn read_obj(fs: &mut AetherionFs<MemDisk>, obj: u64) -> Vec<u8> {
    let size = fs.stat_obj(obj).unwrap().size as usize;
    let mut b = alloc::vec![0u8; size];
    assert_eq!(fs.read(obj, 0, &mut b).unwrap(), size);
    b
}

#[test]
fn a_held_file_outlives_its_last_name_until_released() {
    let mut fs = fresh(4096);
    fs.mkdir("/tmp").unwrap();
    let obj = fs.create("/tmp/sec").unwrap();
    fs.write(obj, 0, &data(1, 70_000)).unwrap();
    fs.commit().unwrap();
    // Unheld: gone at once, as before.
    let other = fs.create("/tmp/plain").unwrap();
    fs.unlink_with("/tmp/plain", &|_| false).unwrap();
    assert_eq!(fs.stat_obj(other).err(), Some(FsError::NotFound));
    // Held: the name goes, the object stays (contents, writes, nlink 0).
    fs.unlink_with("/tmp/sec", &|o| o == obj).unwrap();
    assert_eq!(fs.lookup("/tmp/sec").err(), Some(FsError::NotFound));
    assert!(fs.readdir("/tmp").unwrap().is_empty());
    assert_eq!(fs.orphans().iter().copied().collect::<Vec<_>>(), [obj]);
    assert_eq!(fs.stat_obj(obj).unwrap().nlink, 0);
    assert_eq!(read_obj(&mut fs, obj), data(1, 70_000));
    fs.write(obj, 0, b"rewritten").unwrap();
    // A new file at the old path is another object.
    let reused = fs.create("/tmp/sec").unwrap();
    assert_ne!(reused, obj);
    assert_eq!(fs.read_file("/tmp/sec").unwrap(), b"");
    assert_eq!(&read_obj(&mut fs, obj)[..9], b"rewritten");
    fs.commit().unwrap();
    // Released: its records and (after a collection) its blocks go.
    let before = fs.info().used_blocks;
    assert!(fs.release(obj).unwrap());
    assert!(!fs.release(obj).unwrap(), "once");
    assert!(!fs.release(reused).unwrap(), "a named object is never released");
    assert_eq!(fs.stat_obj(obj).err(), Some(FsError::NotFound));
    fs.commit().unwrap();
    fs.gc().unwrap();
    assert!(fs.info().used_blocks < before);
    assert!(fs.orphans().is_empty());
}

#[test]
fn renaming_over_a_held_file_keeps_it_and_directories_are_never_orphans() {
    let mut fs = fresh(4096);
    let a = fs.create("/a").unwrap();
    let b = fs.create("/b").unwrap();
    fs.write(b, 0, b"old b").unwrap();
    fs.rename_with("/a", "/b", false, false, &|o| o == b).unwrap();
    assert_eq!(fs.lookup("/b").unwrap(), a);
    assert_eq!(read_obj(&mut fs, b), b"old b");
    assert_eq!(fs.stat_obj(b).unwrap().nlink, 0);
    // A hard link's other name keeps it named: no orphan.
    fs.link("/b", "/c").unwrap();
    fs.unlink_with("/b", &|_| true).unwrap();
    assert_eq!(fs.lookup("/c").unwrap(), a);
    assert_eq!(fs.orphans().len(), 1);
    fs.mkdir("/d").unwrap();
    let d = fs.lookup("/d").unwrap();
    fs.unlink_with("/d", &|_| true).unwrap();
    assert_eq!(fs.stat_obj(d).err(), Some(FsError::NotFound));
    assert!(fs.release(b).unwrap());
}

#[test]
fn a_mount_removes_orphans_a_crash_left() {
    let mut fs = fresh(4096);
    let obj = fs.create("/sec").unwrap();
    fs.write(obj, 0, &data(2, 200_000)).unwrap();
    fs.unlink_with("/sec", &|_| true).unwrap();
    fs.commit().unwrap();
    let kept = fs.create("/kept").unwrap();
    fs.write(kept, 0, b"kept").unwrap();
    fs.commit().unwrap();
    // Power lost while the file was still open: the next mount sweeps it.
    let disk = fs.device().power_loss(|_| true);
    let mut fs = AetherionFs::mount(disk, KEY).unwrap();
    assert_eq!(fs.stats().orphans_swept, 1);
    assert!(fs.orphans().is_empty());
    assert_eq!(fs.stat_obj(obj).err(), Some(FsError::NotFound));
    assert_eq!(fs.read_file("/kept").unwrap(), b"kept");
    let used = fs.info().used_blocks;
    fs.commit().unwrap();
    let mut fs = remount(fs);
    assert_eq!(fs.stats().orphans_swept, 0, "committed: nothing left to sweep");
    assert!(fs.info().used_blocks <= used);
    assert_eq!(fs.read_file("/kept").unwrap(), b"kept");
}

#[test]
fn rollbacks_and_subtree_restores_reconcile_orphans() {
    let mut fs = fresh(4096);
    fs.mkdir("/w").unwrap();
    let obj = fs.create("/w/sec").unwrap();
    fs.write(obj, 0, b"then").unwrap();
    fs.snapshot("s").unwrap();
    // Unlinked while open, then the directory is restored: the name comes
    // back, so the object is no orphan any more (a release keeps it).
    fs.write(obj, 0, b"now, longer than then").unwrap();
    fs.unlink_with("/w/sec", &|o| o == obj).unwrap();
    fs.commit().unwrap();
    fs.restore_subtree("s", "/w").unwrap();
    assert!(fs.orphans().is_empty());
    assert_eq!(fs.read_file("/w/sec").unwrap(), b"then");
    assert!(!fs.release(obj).unwrap());
    assert_eq!(fs.read_file("/w/sec").unwrap(), b"then");
    // The same through a whole-volume rollback.
    fs.unlink_with("/w/sec", &|o| o == obj).unwrap();
    fs.commit().unwrap();
    fs.rollback("s").unwrap();
    assert!(fs.orphans().is_empty());
    assert_eq!(fs.read_file("/w/sec").unwrap(), b"then");
    // An orphan the snapshot never named stays one.
    let late = fs.create("/w/late").unwrap();
    fs.unlink_with("/w/late", &|o| o == late).unwrap();
    fs.commit().unwrap();
    fs.restore_subtree("s", "/w").unwrap();
    assert_eq!(fs.orphans().iter().copied().collect::<Vec<_>>(), [late]);
    assert!(fs.release(late).unwrap());
}
