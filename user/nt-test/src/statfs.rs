//! `nt-test statfs` (PUI-47): `statfs` / `fstatfs` report the volume's
//! real size and free blocks (Wine prefixes are placed by free space), and
//! Linux's magic with no blocks for `/proc`.

use std::fs::{self, OpenOptions};
use std::io::Write;

use crate::R;
use crate::sys::{self, StatFs};

/// AetherionFS's `f_type` (`AETH`).
const AETH: u64 = 0x4854_4541;
const PROC_SUPER_MAGIC: u64 = 0x9fa0;
const ENOENT: i32 = 2;
const PATH: &str = "/tmp/nt-statfs";

type F<T> = Result<T, String>;

pub fn run() -> R {
    match probe() {
        Ok((root, used)) => {
            println!(
                "nt-test: statfs: / is AetherionFS ({} blocks of {} bytes, {} free), 1 MiB written + fsync took {used} blocks, fstatfs agrees, /proc reports 0 blocks, a missing path ENOENT",
                root.blocks, root.bsize, root.bfree
            );
            Ok(())
        }
        Err(e) => {
            println!("nt-test: FAIL statfs: {e}");
            Err(())
        }
    }
}

fn statfs(path: &std::ffi::CStr) -> F<StatFs> {
    sys::statfs(path).map_err(|e| format!("statfs({path:?}): errno {e}"))
}

fn probe() -> F<(StatFs, u64)> {
    let root = statfs(c"/")?;
    if root.magic != AETH || root.bsize != 4096 || root.namelen != 255 {
        return Err(format!("statfs(/): {root:?}"));
    }
    if root.blocks == 0 || root.bfree == 0 || root.bfree >= root.blocks || root.bavail != root.bfree {
        return Err(format!("statfs(/) counts: {root:?}"));
    }
    if statfs(c"/etc")? != root {
        return Err("statfs(/etc) differs from statfs(/)".into());
    }
    // A megabyte written and synced is no longer free.
    let mut f = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(PATH)
        .map_err(|e| format!("open {PATH}: {e}"))?;
    // Content no run wrote before (AetherionFS deduplicates extents: an
    // earlier run's identical bytes would cost no new blocks).
    let mut x = sys::monotonic_ns() ^ (u64::from(std::process::id()) << 40) | 1;
    for _ in 0..16 {
        let chunk: Vec<u8> = (0..65536)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                x as u8
            })
            .collect();
        f.write_all(&chunk).map_err(|e| format!("write: {e}"))?;
    }
    f.sync_all().map_err(|e| format!("fsync: {e}"))?;
    let after = sys::fstatfs(&f).map_err(|e| format!("fstatfs: errno {e}"))?;
    if after.blocks != root.blocks || after.fsid != root.fsid || after.magic != AETH {
        return Err(format!("fstatfs of a file on / {after:?} vs statfs(/) {root:?}"));
    }
    let used = root.bfree.saturating_sub(after.bfree);
    if used < 256 {
        return Err(format!("1 MiB written: only {used} blocks fewer free ({} -> {})", root.bfree, after.bfree));
    }
    drop(f);
    fs::remove_file(PATH).map_err(|e| format!("unlink: {e}"))?;
    let proc = statfs(c"/proc")?;
    if (proc.magic, proc.blocks, proc.bfree) != (PROC_SUPER_MAGIC, 0, 0) {
        return Err(format!("statfs(/proc): {proc:?}"));
    }
    match sys::statfs(c"/no/such/path") {
        Err(ENOENT) => {}
        other => return Err(format!("statfs of a missing path: {other:?}")),
    }
    Ok((root, used))
}
