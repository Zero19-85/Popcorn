//! Reproducible builds (`cargo xtask repro`) and the publishable PCR 8 value.
//!
//! What makes a build reproducible:
//!
//! * **Paths.** Every kernel build gets `--remap-path-prefix` for the
//!   checkout (`.`), `CARGO_HOME` (`/cargo`) and `RUSTUP_HOME` (`/rustup`),
//!   passed through `--config` so the flags *add to* the target's rustflags
//!   in `.cargo/config.toml` instead of replacing them. Without them the
//!   absolute checkout path lands in the DWARF and, through ThinLTO's module
//!   hashes, in local symbol names (`.llvm.<hash>`). Cargo leaves rustflags
//!   out of `-C metadata`, so two checkouts get the same symbol hashes.
//! * **Time.** `SOURCE_DATE_EPOCH` (reproducible-builds.org) or, without
//!   it, the commit time of `HEAD` dates the ISO: every file and directory
//!   staged for `xorriso` gets that mtime and `xorriso` gets the variable
//!   (volume dates, the El Torito catalog, the GPT GUIDs). The USB image's
//!   FAT dates are a constant and its GUIDs derive from its contents.
//! * **Version line.** `AETHERION_COMMIT` overrides the commit xtask would
//!   ask git for, so copies outside the repository print the same one.
//!
//! The kernel itself embeds no time, host name or path: panic locations are
//! workspace-relative, `core`'s are `/rustc/<hash>/...`.
//!
//! `repro` copies every tracked file (as in the working tree) into two
//! fresh trees at different depths under the temporary directory
//! (`$TMPDIR/aetherion-repro`), runs `cargo xtask iso --release` and
//! `cargo xtask usb-image --release` in each, and requires the kernel ELF,
//! the ISO and the USB image to be byte-identical. It then writes
//! `target/aetherion/repro/MANIFEST`: SHA-256 of each artifact, the kernel
//! image's SHA-256 (`__text_start..__rodata_end`, what the kernel measures)
//! and the PCR 8 value it produces (`ophanim_attest::pcr::kernel_pcr`).
//!
//! The trees must not lie inside another cargo project: cargo merges the
//! `.cargo/config.toml` of every parent directory, so a tree under the
//! checkout's `target/` got the kernel's rustflags twice (the same code,
//! but other ThinLTO symbol hashes than a build in the checkout itself).
//! `build_tree` refuses such a path.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use cherub_crypto::sha2::sha256;

use crate::stack::Elf;
use crate::{KERNEL_BIN, KERNEL_TARGET, Result, USB_IMAGE, cargo, git_commit, hex, limine_dir, out_dir, root};

/// `SOURCE_DATE_EPOCH` when nothing else gives one: 2026-01-01 00:00:00
/// UTC (the kernel's wall-clock fallback, and the USB image's FAT date).
pub const FALLBACK_EPOCH: u64 = 1_767_225_600;

/// A TOML basic string.
fn toml_str(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if c.is_control() => out.push_str(&format!("\\u{:04x}", u32::from(c))),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn home_dir(var: &str, default: &str) -> Option<PathBuf> {
    std::env::var_os(var).map(PathBuf::from).or_else(|| std::env::var_os("HOME").map(|h| Path::new(&h).join(default)))
}

/// The `--remap-path-prefix` flags of a kernel build of the checkout at
/// `root`: the toolchain and cargo homes first, the checkout last (rustc
/// applies the last matching prefix, so a checkout inside one of them still
/// maps to `.`).
pub fn remap_flags(root: &Path, cargo_home: Option<&Path>, rustup_home: Option<&Path>) -> Vec<String> {
    let mut flags = Vec::new();
    for (from, to) in [(cargo_home, "/cargo"), (rustup_home, "/rustup"), (Some(root), ".")] {
        if let Some(from) = from {
            flags.push(format!("--remap-path-prefix={}={to}", from.display()));
        }
    }
    flags
}

/// `cargo --config` arguments that add [`remap_flags`] to the kernel
/// target's rustflags.
pub fn remap_config(root: &Path) -> [String; 2] {
    let flags =
        remap_flags(root, home_dir("CARGO_HOME", ".cargo").as_deref(), home_dir("RUSTUP_HOME", ".rustup").as_deref());
    let list = flags.iter().map(|f| toml_str(f)).collect::<Vec<_>>().join(", ");
    ["--config".into(), format!("target.{KERNEL_TARGET}.rustflags = [{list}]")]
}

/// The build time: `SOURCE_DATE_EPOCH`, else the commit time of `HEAD`,
/// else [`FALLBACK_EPOCH`].
pub fn source_date_epoch() -> Result<u64> {
    if let Some(v) = std::env::var_os("SOURCE_DATE_EPOCH") {
        let v = v.to_string_lossy();
        return v.trim().parse().map_err(|_| format!("SOURCE_DATE_EPOCH={v:?} is not a number of seconds"));
    }
    let commit_time = Command::new("git")
        .current_dir(root())
        .args(["log", "-1", "--format=%ct", "HEAD"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| String::from_utf8_lossy(&o.stdout).trim().parse().ok());
    Ok(commit_time.unwrap_or(FALLBACK_EPOCH))
}

/// Give every file and directory under `dir` (and `dir`) the mtime `epoch`,
/// children before their directory.
pub fn set_tree_mtime(dir: &Path, epoch: u64) -> Result {
    let time = UNIX_EPOCH + Duration::from_secs(epoch);
    let mut entries: Vec<_> = fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))?.collect();
    entries.sort_by_key(|e| e.as_ref().map(fs::DirEntry::path).ok());
    for entry in entries {
        let path = entry.map_err(|e| e.to_string())?.path();
        if path.is_dir() {
            set_tree_mtime(&path, epoch)?;
        } else {
            set_mtime(&path, time)?;
        }
    }
    set_mtime(dir, time)
}

fn set_mtime(path: &Path, time: SystemTime) -> Result {
    fs::File::open(path).and_then(|f| f.set_modified(time)).map_err(|e| format!("set mtime of {}: {e}", path.display()))
}

/// The kernel's text and read-only data as Limine loads them:
/// `__text_start..__rodata_end`, each byte from the `PT_LOAD` segment that
/// covers it, zero where none does (page padding between segments, which
/// the bootloader's zeroed allocations leave zero).
pub fn kernel_image(elf: &Elf) -> Result<Vec<u8>> {
    let start = elf.symbol("__text_start").ok_or("the kernel has no __text_start symbol")?;
    let end = elf.symbol("__rodata_end").ok_or("the kernel has no __rodata_end symbol")?;
    let len = end.checked_sub(start).filter(|&l| l > 0 && l < 1 << 30).ok_or("bad __text_start..__rodata_end")?;
    let mut image = vec![0u8; len as usize];
    for seg in elf.loads()? {
        let file_end = seg.vaddr + seg.filesz;
        let (lo, hi) = (seg.vaddr.max(start), file_end.min(end));
        if lo >= hi {
            continue;
        }
        let src =
            elf.file_bytes(seg.offset + (lo - seg.vaddr), hi - lo).ok_or("a PT_LOAD segment lies outside the file")?;
        image[(lo - start) as usize..(hi - start) as usize].copy_from_slice(src);
    }
    Ok(image)
}

/// (SHA-256 of the kernel image, the PCR 8 value it measures to) of the
/// kernel ELF at `path`.
pub fn kernel_measurement(path: &Path) -> Result<([u8; 32], [u8; 32])> {
    let data = fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let image = kernel_image(&Elf::parse(data)?)?;
    Ok((sha256(&[&image]), ophanim_attest::pcr::kernel_pcr(&image)))
}

/// The first four bytes of PCR 8 the kernel printed on its `attest` line
/// (`... -> PCR 8 0a1b2c3d..; ...`), if it printed one.
pub fn logged_pcr8(log: &str) -> Option<String> {
    let at = log.find("-> PCR 8 ")? + "-> PCR 8 ".len();
    let hex = log.get(at..at + 8)?;
    hex.chars().all(|c| c.is_ascii_hexdigit()).then(|| hex.to_owned())
}

/// Every tracked file of the checkout, relative to it (as in the working
/// tree: modified files included, deleted ones skipped).
fn tracked_files() -> Result<Vec<PathBuf>> {
    let out = Command::new("git")
        .current_dir(root())
        .args(["ls-files", "-z"])
        .output()
        .map_err(|e| format!("git ls-files: {e}"))?;
    if !out.status.success() {
        return Err("`cargo xtask repro` needs a git checkout (git ls-files failed)".into());
    }
    Ok(out
        .stdout
        .split(|&b| b == 0)
        .filter(|p| !p.is_empty())
        .map(|p| PathBuf::from(String::from_utf8_lossy(p).into_owned()))
        .filter(|p| root().join(p).is_file())
        .collect())
}

/// One reproduction tree's artifacts.
struct Build {
    tree: PathBuf,
    kernel: PathBuf,
    iso: PathBuf,
    usb: PathBuf,
}

/// Where `repro` builds its two trees: outside every cargo project.
fn trees_dir() -> PathBuf {
    std::env::temp_dir().join("aetherion-repro")
}

/// A cargo configuration in a parent directory of `tree` (other than
/// `CARGO_HOME`'s, which every build reads alike): it would be merged into
/// the tree's own and change the build.
fn parent_cargo_config(tree: &Path, cargo_home: Option<&Path>) -> Option<PathBuf> {
    tree.ancestors().skip(1).find_map(|dir| {
        let cfg = dir.join(".cargo");
        if Some(cfg.as_path()) == cargo_home {
            return None;
        }
        ["config.toml", "config"].iter().map(|f| cfg.join(f)).find(|p| p.is_file())
    })
}

fn build_tree(tree: &Path, files: &[PathBuf], commit: &str, epoch: u64) -> Result<Build> {
    if let Some(cfg) = parent_cargo_config(tree, home_dir("CARGO_HOME", ".cargo").as_deref()) {
        return Err(format!("{} would merge {} into its build: build outside it", tree.display(), cfg.display()));
    }
    if tree.exists() {
        fs::remove_dir_all(tree).map_err(|e| format!("{}: {e}", tree.display()))?;
    }
    for f in files {
        let to = tree.join(f);
        fs::create_dir_all(to.parent().expect("a file has a parent")).map_err(|e| e.to_string())?;
        fs::copy(root().join(f), &to).map_err(|e| format!("copy {}: {e}", f.display()))?;
    }
    println!("xtask: repro: building in {}", tree.display());
    for args in [&["xtask", "iso", "--release"][..], &["xtask", "usb-image", "--release"]] {
        let st = cargo()
            .current_dir(tree)
            .args(args)
            .env("AETHERION_COMMIT", commit)
            .env("SOURCE_DATE_EPOCH", epoch.to_string())
            .env("LIMINE_DIR", limine_dir())
            .env_remove("CARGO_TARGET_DIR")
            .status()
            .map_err(|e| format!("cargo {}: {e}", args.join(" ")))?;
        if !st.success() {
            return Err(format!("`cargo {}` in {} failed ({st})", args.join(" "), tree.display()));
        }
    }
    let out = tree.join("target").join("aetherion");
    Ok(Build {
        tree: tree.to_path_buf(),
        kernel: tree.join("target").join(KERNEL_TARGET).join("release").join(KERNEL_BIN),
        iso: out.join("aetherion.iso"),
        usb: out.join(USB_IMAGE),
    })
}

fn file_sha256(path: &Path) -> Result<[u8; 32]> {
    fs::read(path).map(|b| sha256(&[&b])).map_err(|e| format!("{}: {e}", path.display()))
}

/// `cargo xtask repro`: two independent release builds from copies of the
/// checkout at different paths must produce the same kernel, ISO and USB
/// image; the manifest publishes their digests and the PCR 8 value.
pub fn repro(keep: bool) -> Result {
    let files = tracked_files()?;
    let commit = git_commit();
    let epoch = source_date_epoch()?;
    let dir = out_dir().join("repro");
    let trees = trees_dir();
    println!(
        "xtask: repro: {} tracked files, commit {commit}, SOURCE_DATE_EPOCH {epoch}, two trees under {}",
        files.len(),
        trees.display()
    );
    let a = build_tree(&trees.join("a").join("aetherion"), &files, &commit, epoch)?;
    let b = build_tree(&trees.join("b").join("second-checkout").join("src"), &files, &commit, epoch)?;

    let mut rows = Vec::new();
    let mut differ = Vec::new();
    for (name, pa, pb) in
        [(KERNEL_BIN, &a.kernel, &b.kernel), ("aetherion.iso", &a.iso, &b.iso), (USB_IMAGE, &a.usb, &b.usb)]
    {
        let (da, db) = (file_sha256(pa)?, file_sha256(pb)?);
        if da != db {
            differ.push(format!("{name}: {} vs {}", hex(&da), hex(&db)));
        }
        rows.push((name, da));
    }
    let (image_a, pcr_a) = kernel_measurement(&a.kernel)?;
    let (image_b, pcr_b) = kernel_measurement(&b.kernel)?;
    if (image_a, pcr_a) != (image_b, pcr_b) {
        differ.push(format!("kernel image / PCR 8: {} vs {}", hex(&pcr_a), hex(&pcr_b)));
    }
    if !differ.is_empty() {
        return Err(format!(
            "the two builds differ (trees kept in {} for diffing):\n  {}",
            trees.display(),
            differ.join("\n  ")
        ));
    }

    let mut manifest = format!(
        "# Aetherion reproducible release build (`cargo xtask repro`)\n\
         version            {}\n\
         commit             {commit}\n\
         SOURCE_DATE_EPOCH  {epoch}\n\
         toolchain          {}\n",
        env!("CARGO_PKG_VERSION"),
        toolchain(),
    );
    for (name, digest) in &rows {
        manifest.push_str(&format!("sha256 {}  {name}\n", hex(digest)));
    }
    // The bootloader is an input, not built here: both trees used these.
    for f in ["BOOTX64.EFI", "limine-uefi-cd.bin"] {
        manifest.push_str(&format!("sha256 {}  limine/{f} (input)\n", hex(&file_sha256(&limine_dir().join(f))?)));
    }
    manifest.push_str(&format!(
        "kernel-image-sha256 {}  (__text_start..__rodata_end as loaded)\n\
         pcr8               {}  (software bank, or a TPM PCR 8 nothing extended before Aetherion)\n",
        hex(&image_a),
        hex(&pcr_a)
    ));
    fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let manifest_path = dir.join("MANIFEST");
    fs::write(&manifest_path, &manifest).map_err(|e| format!("{}: {e}", manifest_path.display()))?;
    if !keep {
        for t in [&a.tree, &b.tree] {
            let top = t.ancestors().find(|p| p.parent() == Some(trees.as_path())).unwrap_or(t);
            fs::remove_dir_all(top).map_err(|e| format!("{}: {e}", top.display()))?;
        }
    }
    print!("{manifest}");
    println!("xtask: repro: two builds at different paths are byte-identical; manifest {}", manifest_path.display());
    Ok(())
}

/// The pinned toolchain channel (`rust-toolchain.toml`).
fn toolchain() -> String {
    fs::read_to_string(root().join("rust-toolchain.toml"))
        .ok()
        .and_then(|t| {
            t.lines().find_map(|l| {
                l.trim()
                    .strip_prefix("channel")
                    .map(|r| r.trim_start_matches([' ', '=']).trim().trim_matches('"').to_owned())
            })
        })
        .unwrap_or_else(|| "unknown".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remap_flags_put_the_checkout_last() {
        let flags = remap_flags(Path::new("/w/aeth"), Some(Path::new("/h/.cargo")), Some(Path::new("/h/.rustup")));
        assert_eq!(
            flags,
            [
                "--remap-path-prefix=/h/.cargo=/cargo",
                "--remap-path-prefix=/h/.rustup=/rustup",
                "--remap-path-prefix=/w/aeth=."
            ]
        );
        assert_eq!(remap_flags(Path::new("/w"), None, None), ["--remap-path-prefix=/w=."]);
    }

    #[test]
    fn toml_strings_are_escaped() {
        assert_eq!(toml_str(r#"/a "b"\c"#), r#""/a \"b\"\\c""#);
        assert_eq!(toml_str("x\ty"), "\"x\\u0009y\"");
    }

    #[test]
    fn logged_pcr8_reads_the_attest_line() {
        let log = "  attest      PCRs: software bank (no TPM); machine key: per boot; kernel image 3120 KiB -> PCR 8 0a1b2c3d..; 7 events";
        assert_eq!(logged_pcr8(log).as_deref(), Some("0a1b2c3d"));
        assert_eq!(logged_pcr8("no attestation"), None);
        assert_eq!(logged_pcr8("-> PCR 8 0a1b2c"), None);
    }

    #[test]
    fn tree_mtimes_are_set() {
        let dir = std::env::temp_dir().join(format!("aetherion-xtask-mtime-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("sub")).unwrap();
        fs::write(dir.join("sub/f"), b"x").unwrap();
        set_tree_mtime(&dir, FALLBACK_EPOCH).unwrap();
        let want = UNIX_EPOCH + Duration::from_secs(FALLBACK_EPOCH);
        for p in [dir.clone(), dir.join("sub"), dir.join("sub/f")] {
            assert_eq!(fs::metadata(&p).unwrap().modified().unwrap(), want, "{}", p.display());
        }
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn trees_inside_a_cargo_project_are_refused() {
        let dir = std::env::temp_dir().join(format!("aetherion-xtask-cfg-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let tree = dir.join("project/target/repro/a");
        fs::create_dir_all(&tree).unwrap();
        assert_eq!(parent_cargo_config(&tree, None), None);
        fs::create_dir_all(dir.join("project/.cargo")).unwrap();
        fs::write(dir.join("project/.cargo/config.toml"), b"").unwrap();
        assert_eq!(parent_cargo_config(&tree, None), Some(dir.join("project/.cargo/config.toml")));
        // CARGO_HOME's configuration is read by every build alike.
        assert_eq!(parent_cargo_config(&tree, Some(&dir.join("project/.cargo"))), None);
        // The tree's own configuration is its build's.
        assert_eq!(parent_cargo_config(&dir.join("project"), None), None);
        fs::remove_dir_all(&dir).unwrap();
    }
}
