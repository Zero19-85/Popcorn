//! PopcornFS disk images for the Linux personality, made on the host with
//! the kernel's own `popcorn-fs` crate (format, then write files through
//! the same copy-on-write tree the kernel mounts).
//!
//! The image holds the static musl binary `user/linux-test` under three
//! names (`/bin/lxtest`, `/sbin/init`, `/bin/sh`; PopcornFS deduplicates
//! their extents), `user/nt-test` as `/bin/nt-test` (the Windows-primitives
//! test), the hand-assembled dynamic pair `/bin/pie` + its interpreter
//! `/lib/ld-popcorn-x86_64.so.1` (`dynelf.rs`), plus `/etc/rc`, `/etc/motd`
//! and empty `/tmp`, `/var`.

use std::fs::{self, File};
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};

use popcorn_fs::{BLOCK_SIZE, BlockDevice, IoError, PopcornFs};

use crate::{Result, cargo, root, status};

/// Target of the user programs.
pub const USER_TARGET: &str = "x86_64-unknown-linux-musl";
/// The test program's crate (outside the kernel workspace).
pub const USER_CRATE: &str = "user/linux-test";
/// The Windows-primitives test program's crate.
pub const NT_CRATE: &str = "user/nt-test";

/// The script `/sbin/init` runs.
pub const RC: &str = "\
# /etc/rc: run by /sbin/init with /bin/sh (one pipeline per line; stops at the first failure)
echo rc: hello from /bin/sh, a static musl binary on PopcornFS
cat /etc/motd
suite
echo the popcorn linux personality | upper | wc
ps
";

const MOTD: &str = "Welcome to Popcorn: unmodified Linux binaries on a framekernel.\n";

/// A raw image file as a PopcornFS block device.
struct FileDisk {
    file: File,
    blocks: u64,
}

fn io(e: std::io::Error) -> IoError {
    IoError::Device(e.raw_os_error().unwrap_or(0x1_0000) as u32)
}

impl FileDisk {
    fn range(&self, start: u64, len: usize) -> std::result::Result<u64, IoError> {
        let n = (len / BLOCK_SIZE) as u64;
        if len == 0 || !len.is_multiple_of(BLOCK_SIZE) || start.checked_add(n).is_none_or(|e| e > self.blocks) {
            return Err(IoError::OutOfRange);
        }
        Ok(start * BLOCK_SIZE as u64)
    }
}

impl BlockDevice for FileDisk {
    fn block_count(&self) -> u64 {
        self.blocks
    }

    fn read_blocks(&mut self, start: u64, buf: &mut [u8]) -> std::result::Result<(), IoError> {
        let at = self.range(start, buf.len())?;
        self.file.read_exact_at(buf, at).map_err(io)
    }

    fn write_blocks(&mut self, start: u64, data: &[u8]) -> std::result::Result<(), IoError> {
        let at = self.range(start, data.len())?;
        self.file.write_all_at(data, at).map_err(io)
    }

    fn flush(&mut self) -> std::result::Result<(), IoError> {
        self.file.sync_data().map_err(io)
    }
}

/// Build the musl test program; returns the binary.
pub fn build_user() -> Result<PathBuf> {
    build_program(USER_CRATE, "lxtest")
}

/// Build the static musl program in `krate` whose binary is `bin`.
fn build_program(krate: &str, bin: &str) -> Result<PathBuf> {
    let dir = root().join(krate);
    let target_dir = root().join("target").join("user");
    let mut cmd = cargo();
    cmd.current_dir(&dir)
        .args(["build", "--release", "--target", USER_TARGET, "--target-dir"])
        .arg(&target_dir)
        .env_remove("RUSTFLAGS")
        .env_remove("CARGO_ENCODED_RUSTFLAGS")
        .env_remove("CARGO_BUILD_TARGET");
    status(&mut cmd).map_err(|e| format!("{e} (is the {USER_TARGET} target installed? see rust-toolchain.toml)"))?;
    let bin = target_dir.join(USER_TARGET).join("release").join(bin);
    let data = fs::read(&bin).map_err(|e| format!("{}: {e}", bin.display()))?;
    // A static-pie or static executable: ELF64, x86_64, and no PT_INTERP.
    let phoff = u64::from_le_bytes(data[32..40].try_into().unwrap()) as usize;
    let phnum = usize::from(u16::from_le_bytes([data[56], data[57]]));
    let interp =
        (0..phnum).any(|i| u32::from_le_bytes(data[phoff + i * 56..phoff + i * 56 + 4].try_into().unwrap()) == 3);
    if &data[..4] != b"\x7fELF" || data[4] != 2 || u16::from_le_bytes([data[18], data[19]]) != 62 || interp {
        return Err(format!("{} is not a static x86_64 ELF64 executable", bin.display()));
    }
    Ok(bin)
}

/// Write a fresh `mib`-MiB image at `img` holding the Linux userland.
pub fn make_linux_disk(img: &Path, mib: u64) -> Result<()> {
    let bin = build_user()?;
    let program = fs::read(&bin).map_err(|e| format!("{}: {e}", bin.display()))?;
    let nt_bin = build_program(NT_CRATE, "nt-test")?;
    let nt = fs::read(&nt_bin).map_err(|e| format!("{}: {e}", nt_bin.display()))?;
    let file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(img)
        .map_err(|e| format!("{}: {e}", img.display()))?;
    file.set_len(mib << 20).map_err(|e| e.to_string())?;
    let mut disk = FileDisk { file, blocks: (mib << 20) / BLOCK_SIZE as u64 };
    let uuid: [u8; 16] = *popcorn_fs::blake3::hash(img.to_string_lossy().as_bytes()).as_bytes().first_chunk().unwrap();
    PopcornFs::format(&mut disk, uuid).map_err(|e| format!("format: {e:?}"))?;
    // The MAC key only authenticates extended attributes; none are written here.
    let mut fs = PopcornFs::mount(disk, [0; 32]).map_err(|e| format!("mount: {e:?}"))?;
    let fail = |what: &str, e: popcorn_fs::FsError| format!("{what}: {e:?}");
    for d in ["/bin", "/sbin", "/etc", "/lib", "/tmp", "/var"] {
        fs.mkdir(d).map_err(|e| fail(d, e))?;
    }
    for p in ["/bin/lxtest", "/sbin/init", "/bin/sh"] {
        fs.write_file(p, &program).map_err(|e| fail(p, e))?;
    }
    fs.write_file("/bin/nt-test", &nt).map_err(|e| fail("/bin/nt-test", e))?;
    // The dynamic-loading pair: a PIE and the interpreter its PT_INTERP names.
    fs.write_file(crate::dynelf::INTERP_PATH, &crate::dynelf::interpreter())
        .map_err(|e| fail(crate::dynelf::INTERP_PATH, e))?;
    fs.write_file(crate::dynelf::PIE_PATH, &crate::dynelf::pie()).map_err(|e| fail(crate::dynelf::PIE_PATH, e))?;
    fs.write_file("/etc/rc", RC.as_bytes()).map_err(|e| fail("/etc/rc", e))?;
    fs.write_file("/etc/motd", MOTD.as_bytes()).map_err(|e| fail("/etc/motd", e))?;
    fs.commit().map_err(|e| fail("commit", e))?;
    let info = fs.info();
    fs.unmount().map_err(|e| fail("unmount", e))?;
    println!(
        "xtask: disk   {} ({} MiB PopcornFS, {} of {} blocks used; /bin/lxtest = /sbin/init = /bin/sh, {} KiB; /bin/nt-test {} KiB)",
        img.display(),
        mib,
        info.used_blocks,
        info.total_blocks,
        program.len() / 1024,
        nt.len() / 1024
    );
    Ok(())
}
