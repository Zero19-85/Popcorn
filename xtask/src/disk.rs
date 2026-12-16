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
//! `/lib/ld-aetherion-x86_64.so.1` (`dynelf.rs`), the real-musl dynamic
//! program `user/musl-dyn` as `/bin/musl-dyn` with the host's musl `libc.so`
//! as its interpreter `/lib/ld-musl-x86_64.so.1` (see [`build_musl_dyn`]),
//! plus `/etc/rc`, `/etc/motd`, `/etc/hosts` and empty `/tmp`, `/var`.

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
/// The real-musl dynamic test program's crate.
pub const MUSL_CRATE: &str = "user/musl-dyn";
/// musl's dynamic loader in the image: the `PT_INTERP` `/bin/musl-dyn` names.
pub const MUSL_LOADER: &str = "/lib/ld-musl-x86_64.so.1";
/// musl's loader under its other name (on Linux the same file): a symbolic
/// link to [`MUSL_LOADER`], relative as musl's installer makes it.
pub const MUSL_ALIAS: &str = "/lib/libc.musl-x86_64.so.1";
/// The dynamic program in the image.
pub const MUSL_PROGRAM: &str = "/bin/musl-dyn";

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
/// `/etc/hosts`: `localhost` is loopback (musl's resolver reads it first).
const HOSTS: &str = "127.0.0.1\tlocalhost\n";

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

/// musl's `libc.so` on the host (musl's shared libc *is* its dynamic loader):
/// in `MUSL_LIB` (a directory) if set, else where Debian/Ubuntu (`musl-dev`),
/// Arch (`musl`) or a source build put it.
pub fn musl_libc() -> Result<PathBuf> {
    let dirs: Vec<PathBuf> = match std::env::var_os("MUSL_LIB") {
        Some(d) => vec![d.into()],
        None => ["/usr/lib/x86_64-linux-musl", "/usr/lib/musl/lib", "/usr/local/musl/lib"].map(PathBuf::from).to_vec(),
    };
    dirs.iter().map(|d| d.join("libc.so")).find(|p| p.is_file()).ok_or_else(|| {
        format!(
            "musl's libc.so not found in {dirs:?} ({MUSL_PROGRAM} links against it and the image ships it as \
             {MUSL_LOADER}): install musl-dev (Ubuntu/Debian: `sudo apt install musl-dev`) or set MUSL_LIB to the \
             directory holding libc.so"
        )
    })
}

/// An ELF64 x86-64 file's type (`e_type`) and the contents of its `PT_INTERP`.
fn elf_kind(data: &[u8]) -> Option<(u16, Option<Vec<u8>>)> {
    if data.len() < 64 || &data[..4] != b"\x7fELF" || data[4] != 2 || u16::from_le_bytes([data[18], data[19]]) != 62 {
        return None;
    }
    let rd64 = |o: usize| Some(u64::from_le_bytes(data.get(o..o + 8)?.try_into().ok()?));
    let phoff = rd64(32)? as usize;
    let phnum = usize::from(u16::from_le_bytes([data[56], data[57]]));
    let mut interp = None;
    for i in 0..phnum {
        let ph = phoff + i * 56;
        if u32::from_le_bytes(data.get(ph..ph + 4)?.try_into().ok()?) == 3 {
            let (off, len) = (rd64(ph + 8)? as usize, rd64(ph + 32)? as usize);
            interp = Some(data.get(off..off + len)?.to_vec());
        }
    }
    Some((u16::from_le_bytes([data[16], data[17]]), interp))
}

/// Build `/bin/musl-dyn`: a std program dynamically linked against the
/// host's musl `libc.so` (`-crt-static`; Rust's self-contained musl start
/// files; `PT_INTERP` = [`MUSL_LOADER`]). std is rebuilt with LLVM's
/// libunwind linked in (`-Z build-std-features=llvm-libunwind`): Rust's
/// dynamic musl std would otherwise need a musl `libgcc_s`, which
/// distributions do not ship. Returns the program and the loader's bytes.
pub fn build_musl_dyn() -> Result<(Vec<u8>, Vec<u8>)> {
    let libc = musl_libc()?;
    let libdir = libc.parent().ok_or("libc.so has no directory")?.to_str().ok_or("non-UTF-8 MUSL_LIB")?;
    let target_dir = root().join("target").join("user-dyn");
    // Encoded (0x1f-separated) so a MUSL_LIB with spaces stays one argument.
    let flags = [
        "-C",
        "target-feature=-crt-static",
        "-C",
        "link-self-contained=yes",
        "-L",
        &format!("native={libdir}"),
        "-C",
        &format!("link-arg=-Wl,--dynamic-linker={MUSL_LOADER}"),
    ]
    .join("\x1f");
    let mut cmd = cargo();
    cmd.current_dir(root().join(MUSL_CRATE))
        .args(["build", "--release", "--target", USER_TARGET, "--target-dir"])
        .arg(&target_dir)
        // Naming features replaces std's defaults: keep `panic-unwind`, or
        // std would take panic_unwind (and a second core) from the sysroot.
        .args(["-Z", "build-std=std,panic_unwind", "-Z", "build-std-features=llvm-libunwind,panic-unwind"])
        .env_remove("RUSTFLAGS")
        .env("CARGO_ENCODED_RUSTFLAGS", flags)
        .env_remove("CARGO_BUILD_TARGET");
    status(&mut cmd).map_err(|e| format!("{e} (building {MUSL_CRATE} against {})", libc.display()))?;
    let bin = target_dir.join(USER_TARGET).join("release").join("musl-dyn");
    let program = fs::read(&bin).map_err(|e| format!("{}: {e}", bin.display()))?;
    let loader = fs::read(&libc).map_err(|e| format!("{}: {e}", libc.display()))?;
    let want = [MUSL_LOADER.as_bytes(), b"\0"].concat();
    match elf_kind(&program) {
        Some((3, Some(i))) if i == want => {}
        k => return Err(format!("{} is not a PIE with PT_INTERP {MUSL_LOADER}: {k:?}", bin.display())),
    }
    match elf_kind(&loader) {
        Some((3, None)) => {}
        k => return Err(format!("{} is not an ET_DYN loader without PT_INTERP: {k:?}", libc.display())),
    }
    Ok((program, loader))
}

/// `/README` of a fresh data volume.
pub const DATA_README: &str = "Aetherion /data: the persistent volume of this stick (SOVDATA).\n";

/// A fresh `mib`-MiB AetherionFS volume for the `SOVDATA` partition
/// (`--data`): only `/README`. Deterministic (fixed UUID, no clock).
pub fn make_data_volume(mib: u64, lock: Option<&DataLock>) -> Result<Vec<u8>> {
    let blocks = (mib << 20) / BLOCK_SIZE as u64;
    let mut disk = cherub_fs::MemDisk::new(blocks);
    let uuid: [u8; 16] = *cherub_fs::blake3::hash(b"aetherion data volume").as_bytes().first_chunk().unwrap();
    let mut fs = match lock {
        None => {
            AetherionFs::format(&mut disk, uuid).map_err(|e| format!("format: {e:?}"))?;
            AetherionFs::mount(disk, [0; 32]).map_err(|e| format!("mount: {e:?}"))?
        }
        Some(l) => {
            // The volume key and the salt are random: an encrypted image is
            // never reproducible (and must not be).
            let mut secret = [0u8; 48];
            fs::File::open("/dev/urandom")
                .and_then(|mut f| std::io::Read::read_exact(&mut f, &mut secret))
                .map_err(|e| format!("/dev/urandom: {e}"))?;
            let vk: [u8; 32] = *secret.first_chunk().unwrap();
            let salt: [u8; 16] = *secret.last_chunk().unwrap();
            secret.fill(0);
            AetherionFs::format_encrypted(&mut disk, uuid, &vk, &l.passphrase, l.params, salt, &mut || {})
                .map_err(|e| format!("format (encrypted): {e:?}"))?;
            let vk = cherub_fs::crypt::Key32::new(vk);
            AetherionFs::mount_unlocked(disk, &vk).map_err(|e| format!("mount: {e:?}"))?
        }
    };
    fs.write_file("/README", DATA_README.as_bytes()).map_err(|e| format!("/README: {e:?}"))?;
    fs.commit().map_err(|e| format!("commit: {e:?}"))?;
    let disk = fs.unmount().map_err(|e| format!("unmount: {e:?}"))?;
    Ok((0..blocks).flat_map(|b| disk.block(b)).collect())
}

/// How `usb-image --data` encrypts the `/data` volume: the passphrase (from
/// `--passphrase-file`, one trailing newline dropped) and the Argon2id cost.
#[derive(Clone)]
pub struct DataLock {
    pub passphrase: Vec<u8>,
    pub params: cherub_fs::crypt::Params,
}

impl std::fmt::Debug for DataLock {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "DataLock({} bytes, {:?})", self.passphrase.len(), self.params)
    }
}

impl DataLock {
    /// Read the passphrase from `path`; `params` is the cost (the default
    /// unless overridden for QEMU).
    pub fn from_file(path: &Path, params: cherub_fs::crypt::Params) -> Result<Self> {
        let mut passphrase = fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
        if passphrase.last() == Some(&b'\n') {
            passphrase.pop();
            if passphrase.last() == Some(&b'\r') {
                passphrase.pop();
            }
        }
        if passphrase.is_empty() || passphrase.len() > cherub_fs::crypt::MAX_PASSPHRASE {
            return Err(format!(
                "{}: a passphrase of 1..={} bytes, not {}",
                path.display(),
                cherub_fs::crypt::MAX_PASSPHRASE,
                passphrase.len()
            ));
        }
        let p = params;
        if p.m_kib > cherub_fs::crypt::MAX_M_KIB || p.t > cherub_fs::crypt::MAX_T || p.p > cherub_fs::crypt::MAX_P {
            return Err(format!("Argon2id {p:?} is beyond what the kernel accepts"));
        }
        Ok(Self { passphrase, params })
    }
}

/// Read `path` from an AetherionFS volume image (the self-test's host side),
/// unlocking it with `passphrase` if it is encrypted.
pub fn read_volume_file(img: &[u8], path: &str, passphrase: Option<&[u8]>) -> Result<Vec<u8>> {
    let blocks = img.len() as u64 / BLOCK_SIZE as u64;
    let mut disk = cherub_fs::MemDisk::new(blocks);
    disk.write_blocks(0, &img[..(blocks as usize) * BLOCK_SIZE]).map_err(|e| format!("{e:?}"))?;
    let mut fs = match passphrase {
        None => AetherionFs::mount(disk, [0; 32]).map_err(|e| format!("mount: {e:?}"))?,
        Some(p) => {
            let vk = AetherionFs::unlock(&mut disk, p, &mut || {}).map_err(|e| format!("unlock: {e:?}"))?;
            AetherionFs::mount_unlocked(disk, &vk).map_err(|e| format!("mount: {e:?}"))?
        }
    };
    fs.read_file(path).map_err(|e| format!("{path}: {e:?}"))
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
    let (musl_dyn, ld_musl) = build_musl_dyn()?;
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
    // A real musl dynamic program and musl's loader.
    fs.write_file(MUSL_LOADER, &ld_musl).map_err(|e| fail(MUSL_LOADER, e))?;
    fs.symlink(MUSL_ALIAS, "ld-musl-x86_64.so.1").map_err(|e| fail(MUSL_ALIAS, e))?;
    fs.write_file(MUSL_PROGRAM, &musl_dyn).map_err(|e| fail(MUSL_PROGRAM, e))?;
    fs.write_file("/etc/rc", RC.as_bytes()).map_err(|e| fail("/etc/rc", e))?;
    fs.write_file("/etc/motd", MOTD.as_bytes()).map_err(|e| fail("/etc/motd", e))?;
    fs.write_file("/etc/hosts", HOSTS.as_bytes()).map_err(|e| fail("/etc/hosts", e))?;
    fs.commit().map_err(|e| fail("commit", e))?;
    let info = fs.info();
    fs.unmount().map_err(|e| fail("unmount", e))?;
    println!(
        "xtask: disk   {} ({} MiB AetherionFS, {} of {} blocks used; /bin/lxtest = /sbin/init = /bin/sh, {} KiB; /bin/nt-test {} KiB; /bin/ntbig {} MiB; {MUSL_PROGRAM} {} KiB + {MUSL_LOADER} {} KiB, {MUSL_ALIAS} -> it)",
        img.display(),
        mib,
        info.used_blocks,
        info.total_blocks,
        program.len() / 1024,
        nt.len() / 1024,
        big.len() >> 20,
        musl_dyn.len() / 1024,
        ld_musl.len() / 1024
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{DATA_README, DataLock, elf_kind, make_data_volume, read_volume_file};

    #[test]
    fn data_volume_round_trip() {
        let img = make_data_volume(4, None).unwrap();
        assert_eq!(img.len(), 4 << 20);
        assert_eq!(read_volume_file(&img, "/README", None).unwrap(), DATA_README.as_bytes());
        assert!(read_volume_file(&img, "/boots", None).is_err());
        assert_eq!(make_data_volume(4, None).unwrap(), img, "deterministic");
        // Encrypted: unlocks with its passphrase only, nothing in clear, and
        // a fresh random key every time.
        let lock = DataLock {
            passphrase: b"pass phrase".to_vec(),
            params: cherub_fs::crypt::Params { m_kib: 64, t: 1, p: 1 },
        };
        let enc = make_data_volume(4, Some(&lock)).unwrap();
        assert_eq!(read_volume_file(&enc, "/README", Some(b"pass phrase")).unwrap(), DATA_README.as_bytes());
        assert!(read_volume_file(&enc, "/README", Some(b"pass phrasE")).is_err());
        assert!(read_volume_file(&enc, "/README", None).is_err(), "a plain mount");
        assert!(!enc.windows(DATA_README.len()).any(|w| w == DATA_README.as_bytes()));
        assert_ne!(make_data_volume(4, Some(&lock)).unwrap(), enc, "random key and salt");
    }

    #[test]
    fn elf_kind_reads_type_and_interpreter() {
        // The hand-assembled pair: a PIE naming its interpreter, and an
        // ET_DYN interpreter without one (what ld-musl must look like).
        let pie = crate::dynelf::pie();
        let want = [crate::dynelf::INTERP_PATH.as_bytes(), b"\0"].concat();
        assert_eq!(elf_kind(&pie), Some((3, Some(want))));
        assert_eq!(elf_kind(&crate::dynelf::interpreter()), Some((3, None)));
        // Not ELF64 x86-64, or truncated program headers.
        assert_eq!(elf_kind(b"\x7fELF"), None);
        let mut i386 = pie.clone();
        i386[18] = 3;
        assert_eq!(elf_kind(&i386), None);
        assert_eq!(elf_kind(&pie[..80]), None);
    }
}
