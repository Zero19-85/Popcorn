//! AetherionFS disk images for the Linux personality, made on the host with
//! the kernel's own `cherub-fs` crate (format, then write files through
//! the same copy-on-write tree the kernel mounts).
//!
//! The image holds the static musl binary `user/linux-test` under three
//! names (`/bin/lxtest`, `/sbin/init`, `/bin/sh`; AetherionFS deduplicates
//! their extents), `user/nt-test` as `/bin/nt-test` (the Windows-primitives
//! test) and, built with its `big` feature, as `/bin/ntbig` (a 128 MiB
//! program for demand-paged loading; its blob dedups to a few extents), the
//! hand-assembled dynamic pair `/bin/pie` + its interpreter
//! `/lib/ld-aetherion-x86_64.so.1` (`dynelf.rs`), plus `/etc/rc`, `/etc/motd`
//! and empty `/tmp`, `/var`.

use std::fs::{self, File};
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};

use cherub_fs::{AetherionFs, BLOCK_SIZE, BlockDevice, IoError};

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
echo rc: hello from /bin/sh, a static musl binary on AetherionFS
cat /etc/motd
suite
echo the aetherion linux personality | upper | wc
ps
";

const MOTD: &str = "Welcome to Aetherion: unmodified Linux binaries on a framekernel.\n";

/// A raw image file as an AetherionFS block device.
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
    build_variant(krate, bin, "user", &[], &[])
}

/// Size of `/bin/ntbig`'s read-only blob.
pub const NTBIG_BLOB: usize = 128 << 20;
/// The blob's last bytes (`user/nt-test/src/big.rs` checks them).
const NTBIG_MARK: &[u8] = b"aetherion ntbig: the last page of a 128 MiB program";

/// The blob's byte at `i`: periodic per 64 KiB (AetherionFS's extent size, so
/// the 128 MiB dedup to a few extents wherever the linker puts them), then
/// the marker. `big.rs` has the same function.
fn ntbig_byte(i: usize) -> u8 {
    let mark = NTBIG_BLOB - NTBIG_MARK.len();
    if i >= mark { NTBIG_MARK[i - mark] } else { ((i % (64 << 10)) % 251) as u8 ^ 0xa5 }
}

/// Write the blob (only when its bytes differ: rewriting it would rebuild
/// the program every time).
fn ntbig_blob() -> Result<PathBuf> {
    let dir = root().join("target").join("user-big");
    fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let path = dir.join("ntbig-blob.bin");
    let blob: Vec<u8> = (0..NTBIG_BLOB).map(ntbig_byte).collect();
    if fs::read(&path).ok().as_deref() != Some(&blob[..]) {
        fs::write(&path, &blob).map_err(|e| format!("{}: {e}", path.display()))?;
    }
    Ok(path)
}

/// Build `/bin/ntbig`: nt-test with the `big` feature (its own target
/// directory, so `/bin/nt-test`'s binary is never the big one).
pub fn build_ntbig() -> Result<PathBuf> {
    let blob = ntbig_blob()?;
    let blob = blob.to_str().ok_or("non-UTF-8 target path")?;
    build_variant(NT_CRATE, "nt-test", "user-big", &["--features", "big"], &[("NT_BIG_BLOB", blob)])
}

/// Build `krate` into `target/<target_dir>` with extra cargo arguments and
/// environment.
fn build_variant(krate: &str, bin: &str, target_dir: &str, args: &[&str], envs: &[(&str, &str)]) -> Result<PathBuf> {
    let dir = root().join(krate);
    let target_dir = root().join("target").join(target_dir);
    let mut cmd = cargo();
    cmd.current_dir(&dir)
        .args(["build", "--release", "--target", USER_TARGET, "--target-dir"])
        .arg(&target_dir)
        .args(args)
        .envs(envs.iter().copied())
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
    let big_bin = build_ntbig()?;
    let big = fs::read(&big_bin).map_err(|e| format!("{}: {e}", big_bin.display()))?;
    if big.len() < NTBIG_BLOB {
        return Err(format!("{}: {} bytes, the blob was optimised away", big_bin.display(), big.len()));
    }
    let file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(img)
        .map_err(|e| format!("{}: {e}", img.display()))?;
    file.set_len(mib << 20).map_err(|e| e.to_string())?;
    let mut disk = FileDisk { file, blocks: (mib << 20) / BLOCK_SIZE as u64 };
    let uuid: [u8; 16] = *cherub_fs::blake3::hash(img.to_string_lossy().as_bytes()).as_bytes().first_chunk().unwrap();
    AetherionFs::format(&mut disk, uuid).map_err(|e| format!("format: {e:?}"))?;
    // The MAC key only authenticates extended attributes; none are written here.
    let mut fs = AetherionFs::mount(disk, [0; 32]).map_err(|e| format!("mount: {e:?}"))?;
    let fail = |what: &str, e: cherub_fs::FsError| format!("{what}: {e:?}");
    for d in ["/bin", "/sbin", "/etc", "/lib", "/tmp", "/var"] {
        fs.mkdir(d).map_err(|e| fail(d, e))?;
    }
    for p in ["/bin/lxtest", "/sbin/init", "/bin/sh"] {
        fs.write_file(p, &program).map_err(|e| fail(p, e))?;
    }
    fs.write_file("/bin/nt-test", &nt).map_err(|e| fail("/bin/nt-test", e))?;
    fs.write_file("/bin/ntbig", &big).map_err(|e| fail("/bin/ntbig", e))?;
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
        "xtask: disk   {} ({} MiB AetherionFS, {} of {} blocks used; /bin/lxtest = /sbin/init = /bin/sh, {} KiB; /bin/nt-test {} KiB; /bin/ntbig {} MiB)",
        img.display(),
        mib,
        info.used_blocks,
        info.total_blocks,
        program.len() / 1024,
        nt.len() / 1024,
        big.len() >> 20
    );
    Ok(())
}
