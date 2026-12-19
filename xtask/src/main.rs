//! `cargo xtask <command>`: Aetherion's host-side build runner.
//!
//! No crates.io dependencies in the build path: std, plus the workspace's own
//! `cherub-fs` to write AetherionFS disk images, `cherub-crypto` (SHA-256)
//! and `ophanim-attest` (the PCR 8 value of a kernel, `repro`).

#![forbid(unsafe_code)]

use std::ffi::OsString;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::time::{Duration, Instant};

mod disk;
mod dynelf;
mod frame_refs;
mod repro;
mod screen;
mod stack;
mod usb;

const KERNEL_TARGET: &str = "x86_64-unknown-none";
const KERNEL_BIN: &str = "aetherion-kernel";
const LIMINE_REPO: &str = "https://github.com/limine-bootloader/limine.git";
const LIMINE_BRANCH: &str = "v8.x-binary";
/// The only crate allowed to contain `unsafe` code.
const FRAME_CRATE: &str = "seraph-frame";

const USAGE: &str = "\
usage: cargo xtask <command> [options]

commands:
  build          check guardrails, build the kernel ELF
  iso            build + package a UEFI-only Limine ISO (target/aetherion/aetherion.iso)
  run            iso + boot it in qemu-system-x86_64 with OVMF
  test           run host unit tests (descriptor encodings, ring buffer, memory map)
  selftest [N..] boot each self-test in QEMU and check dump + exit code
                 (default: all; `cargo xtask selftest --list` shows cases)
  disk [PATH]    build user/linux-test, user/nt-test and user/musl-dyn
                 (x86_64-unknown-linux-musl; musl-dyn needs the host's musl
                 libc.so: musl-dev or MUSL_LIB) and write a
                 AetherionFS image with /sbin/init, /bin/sh, /etc/rc (default
                 target/aetherion/linux.img)
  usb-image [PATH]
                 build + write a raw GPT disk image with a FAT32 EFI System
                 Partition (Limine BOOTX64.EFI, limine.conf, the kernel) for
                 real UEFI machines (default target/aetherion/aetherion-usb.img;
                 flash with `dd` or Rufus in DD mode, Secure Boot off)
  check-unsafe   verify framekernel unsafe-code guardrails (incl. the
                 seraph-frame reference allowlist)
  stack-check    build the kernel with -Z emit-stack-sizes and bound its
                 stacks: fails on a frame > 16 KiB or a #DF/NMI/#MC path
                 larger than its IST stack; lists unbounded parts (indirect
                 calls, recursion)
  repro [--keep] build the release ISO and USB image twice, from two copies
                 of the checkout at different paths, require byte-identical
                 kernels and images and write target/aetherion/repro/MANIFEST
                 (SHA-256 of each, the kernel image digest and its PCR 8);
                 --keep keeps both trees
  fetch-limine   clone the Limine binary release into ./limine

options:
  --release      build the kernel with the release profile
  --headless     (run) no display window; serial on stdio only
  --no-kvm       (run) force TCG even if /dev/kvm is usable
  --selftest N   (build/iso/run) enable kernel feature selftest-N and the
                 QEMU isa-debug-exit device
  --memory SIZE  (run) guest RAM, e.g. 4G (default 512M)
  --no-la57      (run) hide 5-level paging from the guest CPU (forces 4-level)
  --no-x2apic    (run) hide x2APIC from the guest CPU (the xAPIC MMIO fallback,
                 like an AM5 board in AGESA xAPIC mode)
  --smp TOPOLOGY (run) QEMU -smp value, e.g. 8 or 4,cores=2,threads=2 (default 4)
  --linux        (run) attach a fresh Linux userland disk (NVMe behind an Intel
                 IOMMU); the kernel runs /sbin/init from it
  --usb          (run) boot the USB image (as a USB stick on an xHCI
                 controller) instead of the ISO
  --rootfs       (iso/usb-image/run) build the Linux userland image (as
                 `disk`) and ship it as the Limine module /boot/rootfs.img:
                 without an NVMe AetherionFS volume the kernel mounts it in RAM
                 (writable, volatile: nothing is written back)
  --rootfs-image IMG
                 (iso/usb-image/run) like --rootfs, with an existing AetherionFS
                 image
  --logs         (usb-image, run --usb) add a `SOVLOGS` partition after the
                 ESP: FAT32 with 8 preallocated 256 KiB record files
                 (RECORD00.LOG..RECORD07.LOG) that the kernel writes in place
                 and Ring 3 reaches as /dev/aetherion-logs/<name>
  --data         (usb-image, run --usb) add a `SOVDATA` partition after those:
                 a fresh 32 MiB AetherionFS volume the kernel mounts as the
                 persistent /data (written in place; never formatted by it)
  --passphrase-file F
                 (usb-image, run --usb; with --data) encrypt the SOVDATA volume
                 (AetherionFS format 3) under the passphrase in F (one trailing
                 newline dropped): /data stays locked until a process unlocks
                 it through /dev/aetherion-data. The key is random: such an
                 image is never reproducible
  --data-argon2 M_KIB,T
                 (with --passphrase-file) the Argon2id cost: memory in KiB and
                 passes (default 65536,3: 64 MiB, 3 passes, 1 lane; the kernel
                 refuses more than 262144 KiB or 10 passes). Smaller values are
                 for QEMU tests only
  -- <args>      (run) extra arguments passed straight to QEMU

environment overrides:
  LIMINE_DIR, OVMF_CODE, OVMF_VARS, QEMU (binary path)
  SOURCE_DATE_EPOCH  ISO dates (default: the commit time of HEAD)
  AETHERION_COMMIT   the commit on the kernel's version line (default: git)";

type Result<T = ()> = std::result::Result<T, String>;

#[derive(Default)]
struct Opts {
    release: bool,
    headless: bool,
    no_kvm: bool,
    selftest: Option<String>,
    memory: Option<String>,
    no_la57: bool,
    no_x2apic: bool,
    smp: Option<String>,
    list: bool,
    linux: bool,
    usb: bool,
    /// Ship the Linux userland image as the root module.
    rootfs: bool,
    /// Ship this AetherionFS image as the root module.
    rootfs_image: Option<PathBuf>,
    /// (USB image) Add the `SOVLOGS` log partition after the ESP.
    logs: bool,
    /// (USB image) Add the `SOVDATA` data partition (a fresh AetherionFS).
    data: bool,
    /// (USB image) Encrypt it under the passphrase in this file.
    passphrase_file: Option<PathBuf>,
    /// (USB image) Its Argon2id cost (KiB, passes) instead of the default.
    data_argon2: Option<(u32, u32)>,
    /// (repro) Keep both build trees.
    keep: bool,
    positional: Vec<String>,
    qemu_extra: Vec<OsString>,
}

fn main() -> ExitCode {
    let mut args = std::env::args_os().skip(1);
    let Some(cmd) = args.next() else {
        eprintln!("{USAGE}");
        return ExitCode::FAILURE;
    };
    let mut opts = Opts::default();
    while let Some(a) = args.next() {
        match a.to_str() {
            Some("--release") => opts.release = true,
            Some("--headless") => opts.headless = true,
            Some("--no-kvm") => opts.no_kvm = true,
            Some("--no-la57") => opts.no_la57 = true,
            Some("--no-x2apic") => opts.no_x2apic = true,
            Some("--list") => opts.list = true,
            Some("--linux") => opts.linux = true,
            Some("--usb") => opts.usb = true,
            Some("--rootfs") => opts.rootfs = true,
            Some("--logs") => opts.logs = true,
            Some("--data") => opts.data = true,
            Some("--keep") => opts.keep = true,
            Some("--passphrase-file") => match args.next() {
                Some(p) => opts.passphrase_file = Some(PathBuf::from(p)),
                None => {
                    eprintln!("--passphrase-file needs a file\n\n{USAGE}");
                    return ExitCode::FAILURE;
                }
            },
            Some("--data-argon2") => match args.next().and_then(|a| a.into_string().ok()).and_then(|a| {
                let (m, t) = a.split_once(',')?;
                Some((m.trim().parse().ok()?, t.trim().parse().ok()?))
            }) {
                Some(c) => opts.data_argon2 = Some(c),
                None => {
                    eprintln!("--data-argon2 needs M_KIB,T (e.g. 65536,3)\n\n{USAGE}");
                    return ExitCode::FAILURE;
                }
            },
            Some("--rootfs-image") => match args.next() {
                Some(p) => opts.rootfs_image = Some(PathBuf::from(p)),
                None => {
                    eprintln!("--rootfs-image needs an AetherionFS image path\n\n{USAGE}");
                    return ExitCode::FAILURE;
                }
            },
            Some("--memory") => match args.next().and_then(|a| a.into_string().ok()) {
                Some(m) => opts.memory = Some(m),
                None => {
                    eprintln!("--memory needs a size\n\n{USAGE}");
                    return ExitCode::FAILURE;
                }
            },
            Some("--smp") => match args.next().and_then(|a| a.into_string().ok()) {
                Some(t) => opts.smp = Some(t),
                None => {
                    eprintln!("--smp needs a CPU count or topology\n\n{USAGE}");
                    return ExitCode::FAILURE;
                }
            },
            Some("--selftest") => match args.next().and_then(|a| a.into_string().ok()) {
                Some(name) => opts.selftest = Some(name),
                None => {
                    eprintln!("--selftest needs a case name\n\n{USAGE}");
                    return ExitCode::FAILURE;
                }
            },
            Some("--") => opts.qemu_extra.extend(args.by_ref()),
            Some(p) if matches!(cmd.to_str(), Some("selftest" | "disk" | "usb-image")) && !p.starts_with('-') => {
                opts.positional.push(p.to_owned())
            }
            _ => {
                eprintln!("unknown option {a:?}\n\n{USAGE}");
                return ExitCode::FAILURE;
            }
        }
    }
    let result = match cmd.to_str() {
        Some("build") => build(&opts).map(|_| ()),
        Some("iso") => iso(&opts).map(|_| ()),
        Some("run") => run(&opts),
        Some("test") => test(),
        Some("selftest") => selftest(&opts),
        Some("disk") => {
            let img = opts.positional.first().map_or_else(|| out_dir().join("linux.img"), PathBuf::from);
            disk::make_linux_disk(&img, LINUX_DISK_MIB)
        }
        Some("usb-image") => {
            let img = opts.positional.first().map_or_else(|| out_dir().join(USB_IMAGE), PathBuf::from);
            usb_image(&opts, &img).map(|_| {
                println!("xtask: write it to a USB stick (everything on the stick is lost):");
                println!("         Linux:   sudo dd if={} of=/dev/sdX bs=4M conv=fsync status=progress", img.display());
                println!("         Windows: Rufus -> select the image -> DD image mode");
                println!("       boot it in UEFI mode with Secure Boot disabled (Limine is unsigned).");
            })
        }
        Some("check-unsafe") => check_unsafe(),
        Some("stack-check") => stack::stack_check(opts.release),
        Some("repro") => repro::repro(opts.keep),
        Some("fetch-limine") => fetch_limine(),
        Some("help" | "-h" | "--help") => {
            println!("{USAGE}");
            Ok(())
        }
        _ => Err(format!("unknown command {cmd:?}\n\n{USAGE}")),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("xtask: error: {e}");
            ExitCode::FAILURE
        }
    }
}

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).parent().expect("xtask lives in the workspace root").to_path_buf()
}

fn out_dir() -> PathBuf {
    root().join("target").join("aetherion")
}

fn cargo() -> Command {
    Command::new(std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into()))
}

fn status(cmd: &mut Command) -> Result {
    let st = cmd.status().map_err(|e| format!("failed to spawn {:?}: {e}", cmd.get_program()))?;
    if st.success() { Ok(()) } else { Err(format!("{:?} exited with {st}", cmd.get_program())) }
}

fn host_triple() -> Result<String> {
    let out = Command::new("rustc").arg("-vV").current_dir(root()).output().map_err(|e| e.to_string())?;
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .find_map(|l| l.strip_prefix("host: ").map(str::to_owned))
        .ok_or_else(|| "could not determine host triple from `rustc -vV`".into())
}

// --------------------------------------------------------------------------
// Guardrails
// --------------------------------------------------------------------------

fn workspace_members() -> Result<Vec<PathBuf>> {
    let manifest = fs::read_to_string(root().join("Cargo.toml")).map_err(|e| e.to_string())?;
    let start = manifest.find("members").ok_or("no `members` in workspace Cargo.toml")?;
    let list = &manifest[start..];
    let list = &list[list.find('[').ok_or("bad members")? + 1..list.find(']').ok_or("bad members")?];
    Ok(list.split(',').map(|s| s.trim().trim_matches('"')).filter(|s| !s.is_empty()).map(|s| root().join(s)).collect())
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else { return };
    for e in entries.flatten() {
        let p = e.path();
        if p.is_dir() {
            rust_files(&p, out);
        } else if p.extension().is_some_and(|x| x == "rs") {
            out.push(p);
        }
    }
}

/// Enforce the framekernel rule: only seraph-frame may contain unsafe code.
fn check_unsafe() -> Result {
    let mut problems = Vec::new();
    for dir in workspace_members()? {
        let name = dir.file_name().unwrap().to_string_lossy().into_owned();
        let manifest = fs::read_to_string(dir.join("Cargo.toml")).map_err(|e| format!("{name}: {e}"))?;
        if name == FRAME_CRATE {
            if manifest.contains("[lints]") {
                problems.push(format!("{name}: must not inherit workspace lints (they forbid unsafe_code)"));
            }
            continue;
        }
        if !manifest.contains("[lints]\nworkspace = true") {
            problems.push(format!("{name}/Cargo.toml: missing `[lints] workspace = true`"));
        }
        let mut roots = vec![];
        for r in ["src/lib.rs", "src/main.rs"] {
            if dir.join(r).exists() {
                roots.push(dir.join(r));
            }
        }
        if roots.is_empty() {
            problems.push(format!("{name}: no src/lib.rs or src/main.rs"));
        }
        for r in &roots {
            let src = fs::read_to_string(r).map_err(|e| e.to_string())?;
            if !src.lines().any(|l| l.trim() == "#![forbid(unsafe_code)]") {
                problems
                    .push(format!("{}: missing `#![forbid(unsafe_code)]`", r.strip_prefix(root()).unwrap().display()));
            }
        }
        if name == "xtask" {
            continue; // host tool; its own source necessarily names the banned tokens
        }
        let mut files = vec![];
        rust_files(&dir.join("src"), &mut files);
        for f in files {
            let src = fs::read_to_string(&f).map_err(|e| e.to_string())?;
            for (i, line) in src.lines().enumerate() {
                let code = line.split("//").next().unwrap_or("");
                for banned in ["allow_internal_unsafe", "allow(unsafe_code)", "global_asm!", "asm!("] {
                    if code.contains(banned) {
                        let rel = f.strip_prefix(root()).unwrap().display().to_string();
                        problems.push(format!("{rel}:{}: `{banned}` is only permitted in {FRAME_CRATE}", i + 1));
                    }
                }
            }
        }
    }
    // Inside the frame: every raw pointer -> reference site is reviewed.
    let frame_src = root().join("crates").join(FRAME_CRATE).join("src");
    let refs = frame_refs::check(&frame_src, frame_refs::SITES, &mut problems)?;
    // User programs (built for Linux, run by the personality) follow the
    // same rule: safe Rust only. One documented exception: user/nt-test may
    // use `unsafe` (raw syscalls, a SIGSYS handler, GS loads) in src/sys.rs
    // only, every unsafe line documented by a `// SAFETY:` comment.
    let user = root().join("user");
    for dir in
        fs::read_dir(&user).into_iter().flatten().flatten().map(|e| e.path()).filter(|p| p.join("Cargo.toml").exists())
    {
        let rel = dir.strip_prefix(root()).unwrap().display().to_string();
        if rel == UNSAFE_USER_CRATE {
            check_unsafe_user(&dir, &mut problems)?;
            continue;
        }
        let manifest = fs::read_to_string(dir.join("Cargo.toml")).map_err(|e| format!("{rel}: {e}"))?;
        if !manifest.contains("[lints.rust]\nunsafe_code = \"forbid\"") {
            problems.push(format!("{rel}/Cargo.toml: missing `[lints.rust] unsafe_code = \"forbid\"`"));
        }
        let main = dir.join("src/main.rs");
        let src = fs::read_to_string(&main).map_err(|e| format!("{rel}/src/main.rs: {e}"))?;
        if !src.lines().any(|l| l.trim() == "#![forbid(unsafe_code)]") {
            problems.push(format!("{rel}/src/main.rs: missing `#![forbid(unsafe_code)]`"));
        }
        let mut files = vec![];
        rust_files(&dir.join("src"), &mut files);
        for f in files {
            let src = fs::read_to_string(&f).map_err(|e| e.to_string())?;
            for (i, line) in src.lines().enumerate() {
                let code = line.split("//").next().unwrap_or("");
                for banned in ["unsafe ", "unsafe{", "allow(unsafe_code)", "global_asm!", "asm!("] {
                    if code.contains(banned) {
                        let rel = f.strip_prefix(root()).unwrap().display().to_string();
                        problems.push(format!("{rel}:{}: `{banned}`: user programs are safe Rust only", i + 1));
                    }
                }
            }
        }
    }
    if problems.is_empty() {
        println!(
            "xtask: unsafe guardrails ok (only {FRAME_CRATE} may contain unsafe code; user/ programs are safe Rust, except {UNSAFE_USER_CRATE}/{UNSAFE_USER_FILE}; {refs} reviewed frame reference sites)"
        );
        Ok(())
    } else {
        Err(format!("framekernel guardrail violations:\n  {}", problems.join("\n  ")))
    }
}

/// The one user program allowed `unsafe`, and the only file that may hold it.
const UNSAFE_USER_CRATE: &str = "user/nt-test";
const UNSAFE_USER_FILE: &str = "src/sys.rs";

/// Guardrails of [`UNSAFE_USER_CRATE`]: crate-wide `deny(unsafe_code)` +
/// `undocumented_unsafe_blocks`, unsafe/asm only in [`UNSAFE_USER_FILE`], no
/// `unsafe fn`, and a `// SAFETY:` comment right before every line naming
/// `unsafe` there.
fn check_unsafe_user(dir: &Path, problems: &mut Vec<String>) -> Result {
    let rel = UNSAFE_USER_CRATE;
    let manifest = fs::read_to_string(dir.join("Cargo.toml")).map_err(|e| format!("{rel}: {e}"))?;
    if !manifest.contains("[lints.rust]\nunsafe_code = \"deny\"") {
        problems.push(format!("{rel}/Cargo.toml: missing `[lints.rust] unsafe_code = \"deny\"`"));
    }
    if !manifest.contains("undocumented_unsafe_blocks = \"deny\"") {
        problems.push(format!("{rel}/Cargo.toml: missing `[lints.clippy] undocumented_unsafe_blocks = \"deny\"`"));
    }
    let main = fs::read_to_string(dir.join("src/main.rs")).map_err(|e| format!("{rel}/src/main.rs: {e}"))?;
    if !main.lines().any(|l| l.trim() == "#![deny(unsafe_code)]") {
        problems.push(format!("{rel}/src/main.rs: missing `#![deny(unsafe_code)]`"));
    }
    let mut files = vec![];
    rust_files(&dir.join("src"), &mut files);
    for f in files {
        let src = fs::read_to_string(&f).map_err(|e| e.to_string())?;
        let name = f.strip_prefix(root()).unwrap().display().to_string();
        let exempt = f == dir.join(UNSAFE_USER_FILE);
        let lines: Vec<&str> = src.lines().collect();
        for (i, line) in lines.iter().enumerate() {
            let code = line.split("//").next().unwrap_or("");
            if !exempt {
                for banned in ["unsafe ", "unsafe{", "allow(unsafe_code)", "global_asm!", "asm!("] {
                    if code.contains(banned) {
                        problems.push(format!("{name}:{}: `{banned}` outside {rel}/{UNSAFE_USER_FILE}", i + 1));
                    }
                }
                continue;
            }
            if code.contains("unsafe fn") || code.contains("unsafe trait") {
                problems.push(format!("{name}:{}: no `unsafe fn`/`unsafe trait` (keep the exception minimal)", i + 1));
            }
            if code.contains("unsafe") && !code.contains("allow(unsafe_code)") {
                // The nearest non-blank line above that is not code must be
                // a comment block containing `SAFETY:`.
                let documented = lines[..i]
                    .iter()
                    .rev()
                    .take_while(|l| l.trim_start().starts_with("//"))
                    .any(|l| l.trim_start().starts_with("// SAFETY:"));
                if !documented {
                    problems.push(format!("{name}:{}: `unsafe` without a `// SAFETY:` comment right above", i + 1));
                }
            }
        }
    }
    Ok(())
}

// --------------------------------------------------------------------------
// Build + packaging
// --------------------------------------------------------------------------

fn build(opts: &Opts) -> Result<PathBuf> {
    check_unsafe()?;
    let mut cmd = cargo();
    cmd.current_dir(root()).args(["build", "--package", KERNEL_BIN, "--target", KERNEL_TARGET]);
    // No checkout or home path in the image (reproducible builds, `repro`).
    cmd.args(repro::remap_config(&root()));
    cmd.env("AETHERION_COMMIT", git_commit());
    if opts.release {
        cmd.arg("--release");
    }
    if let Some(case) = &opts.selftest {
        if !SELFTESTS.iter().any(|c| c.feature == case) {
            return Err(format!("unknown selftest feature {case:?}; known: {}", selftest_names()));
        }
        cmd.args(["--features", &format!("{KERNEL_BIN}/selftest-{case}")]);
    }
    status(&mut cmd)?;
    let elf = kernel_elf(opts.release);
    verify_elf(&elf)?;
    println!("xtask: kernel {}", elf.display());
    Ok(elf)
}

/// Where `build` leaves the kernel ELF.
fn kernel_elf(release: bool) -> PathBuf {
    root().join("target").join(KERNEL_TARGET).join(if release { "release" } else { "debug" }).join(KERNEL_BIN)
}

/// Guardrail: the kernel must be an ELF64 x86_64 executable with a
/// higher-half entry point (no 32-bit or identity-mapped entry).
fn verify_elf(path: &Path) -> Result {
    let data = fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if data.len() < 64 || &data[..4] != b"\x7fELF" {
        return Err("kernel is not an ELF file".into());
    }
    if data[4] != 2 {
        return Err("kernel is not ELFCLASS64".into());
    }
    let machine = u16::from_le_bytes([data[18], data[19]]);
    if machine != 62 {
        return Err(format!("kernel e_machine is {machine}, expected 62 (x86_64)"));
    }
    let entry = u64::from_le_bytes(data[24..32].try_into().unwrap());
    if entry < 0xffff_ffff_8000_0000 {
        return Err(format!("kernel entry {entry:#x} is not in the higher half"));
    }
    Ok(())
}

fn limine_dir() -> PathBuf {
    std::env::var_os("LIMINE_DIR").map(PathBuf::from).unwrap_or_else(|| root().join("limine"))
}

fn copy(from: &Path, to: &Path) -> Result {
    if let Some(parent) = to.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    fs::copy(from, to).map(|_| ()).map_err(|e| format!("copy {} -> {}: {e}", from.display(), to.display()))
}

/// Where the root image module goes on the boot medium (ISO or ESP), and
/// the path `limine.conf` loads it from.
const ROOTFS_MODULE: &str = "boot/rootfs.img";

/// The root image to ship as a Limine module, if any: `--rootfs-image`, or
/// with `--rootfs` a freshly built Linux userland image.
fn rootfs_image(opts: &Opts) -> Result<Option<PathBuf>> {
    if let Some(p) = &opts.rootfs_image {
        if !p.is_file() {
            return Err(format!("--rootfs-image {}: no such file", p.display()));
        }
        return Ok(Some(p.clone()));
    }
    if !opts.rootfs {
        return Ok(None);
    }
    let img = out_dir().join("rootfs.img");
    disk::make_linux_disk(&img, LINUX_DISK_MIB)?;
    Ok(Some(img))
}

/// `boot/limine.conf`, plus a `module_path:` line for [`ROOTFS_MODULE`]
/// right after the kernel's `path:` when `module` (Limine refuses to boot
/// an entry whose module file is missing, so the line is only added when the
/// file is shipped).
fn limine_conf(module: bool) -> Result<Vec<u8>> {
    let conf = fs::read_to_string(root().join("boot/limine.conf")).map_err(|e| format!("boot/limine.conf: {e}"))?;
    if module { with_module(&conf).map(String::into_bytes) } else { Ok(conf.into_bytes()) }
}

fn with_module(conf: &str) -> Result<String> {
    let kernel = format!("path: boot():/boot/{KERNEL_BIN}");
    let mut out = String::new();
    let mut added = false;
    for line in conf.lines() {
        out.push_str(line);
        out.push('\n');
        if !added && line.trim() == kernel {
            let indent = &line[..line.len() - line.trim_start().len()];
            out.push_str(&format!("{indent}module_path: boot():/{ROOTFS_MODULE}\n"));
            added = true;
        }
    }
    if added { Ok(out) } else { Err(format!("boot/limine.conf has no `{kernel}` line")) }
}

/// Package a UEFI-only El Torito ISO. No BIOS boot image is embedded and
/// `limine bios-install` is never run.
fn iso(opts: &Opts) -> Result<PathBuf> {
    let elf = build(opts)?;
    let limine = limine_dir();
    for f in ["BOOTX64.EFI", "limine-uefi-cd.bin"] {
        if !limine.join(f).exists() {
            return Err(format!(
                "{} not found; run `cargo xtask fetch-limine` or set LIMINE_DIR",
                limine.join(f).display()
            ));
        }
    }

    let out = out_dir();
    let iso_root = out.join("iso_root");
    if iso_root.exists() {
        fs::remove_dir_all(&iso_root).map_err(|e| e.to_string())?;
    }
    copy(&elf, &iso_root.join("boot").join(KERNEL_BIN))?;
    let rootfs = rootfs_image(opts)?;
    fs::create_dir_all(iso_root.join("boot/limine")).map_err(|e| e.to_string())?;
    fs::write(iso_root.join("boot/limine/limine.conf"), limine_conf(rootfs.is_some())?).map_err(|e| e.to_string())?;
    if let Some(img) = &rootfs {
        copy(img, &iso_root.join(ROOTFS_MODULE))?;
    }
    copy(&limine.join("limine-uefi-cd.bin"), &iso_root.join("boot/limine/limine-uefi-cd.bin"))?;
    copy(&limine.join("BOOTX64.EFI"), &iso_root.join("EFI/BOOT/BOOTX64.EFI"))?;
    // Reproducible: every staged file and directory dated SOURCE_DATE_EPOCH,
    // which xorriso also takes for the volume dates, the El Torito catalog
    // and the GPT GUIDs (`man xorrisofs`, ENVIRONMENT).
    let epoch = repro::source_date_epoch()?;
    repro::set_tree_mtime(&iso_root, epoch)?;

    let iso = out.join("aetherion.iso");
    let output = Command::new("xorriso")
        .env("SOURCE_DATE_EPOCH", epoch.to_string())
        .args(["-as", "mkisofs", "-R", "-r", "-J"])
        .args(["--efi-boot", "boot/limine/limine-uefi-cd.bin", "-efi-boot-part", "--efi-boot-image"])
        .arg("--protective-msdos-label")
        .arg(&iso_root)
        .arg("-o")
        .arg(&iso)
        .output()
        .map_err(|e| format!("failed to run xorriso (sudo apt install xorriso): {e}"))?;
    if !output.status.success() {
        return Err(format!("xorriso failed:\n{}", String::from_utf8_lossy(&output.stderr)));
    }
    println!("xtask: image  {}", iso.display());
    Ok(iso)
}

/// Default file name of the USB image in `target/aetherion`.
const USB_IMAGE: &str = "aetherion-usb.img";
/// Smallest USB image (grown if the kernel needs more room).
const USB_IMAGE_MIB: u64 = 64;
/// The `--logs` partition: size, record files and their size (issue #27).
const LOG_PART_MIB: u64 = 40;
const LOG_RECORDS: usize = 8;
const LOG_RECORD_BYTES: u64 = 256 << 10;
/// The `--data` partition's size (issue #27c).
const DATA_PART_MIB: u64 = 32;

/// Build the kernel and write a raw GPT + FAT32 ESP disk image to `img`
/// with the same layout as the ISO: `/EFI/BOOT/BOOTX64.EFI` (Limine, the
/// UEFI removable-media path), `/boot/limine/limine.conf` and
/// `/boot/aetherion-kernel`. UEFI-only: no BIOS stage is installed.
fn usb_image(opts: &Opts, img: &Path) -> Result {
    usb_image_with(opts, img, &[])
}

/// The `/data` encryption `--passphrase-file` / `--data-argon2` ask for.
fn data_lock(opts: &Opts) -> Result<Option<disk::DataLock>> {
    let Some(f) = &opts.passphrase_file else {
        if opts.data_argon2.is_some() {
            return Err("--data-argon2 needs --passphrase-file".into());
        }
        return Ok(None);
    };
    if !opts.data {
        return Err("--passphrase-file needs --data".into());
    }
    let mut params = cherub_fs::crypt::DEFAULT_PARAMS;
    if let Some((m, t)) = opts.data_argon2 {
        params.m_kib = m;
        params.t = t;
    }
    disk::DataLock::from_file(f, params).map(Some)
}

/// [`usb_image`] with `extra` files on the ESP (another GPT disk GUID: the
/// GUIDs are derived from the contents).
fn usb_image_with(opts: &Opts, img: &Path, extra: &[(&'static str, Vec<u8>)]) -> Result {
    let elf = build(opts)?;
    let limine = limine_dir().join("BOOTX64.EFI");
    let read = |p: &Path| fs::read(p).map_err(|e| format!("{}: {e}", p.display()));
    if !limine.exists() {
        return Err(format!("{} not found; run `cargo xtask fetch-limine` or set LIMINE_DIR", limine.display()));
    }
    let rootfs = rootfs_image(opts)?;
    let mut files = vec![
        ("EFI/BOOT/BOOTX64.EFI", read(&limine)?),
        ("boot/limine/limine.conf", limine_conf(rootfs.is_some())?),
        ("boot/aetherion-kernel", read(&elf)?),
    ];
    if let Some(img) = &rootfs {
        files.push((ROOTFS_MODULE, read(img)?));
    }
    files.extend(extra.iter().cloned());
    let logs = opts.logs.then(|| usb::LogSpec::records(LOG_PART_MIB, LOG_RECORDS, LOG_RECORD_BYTES));
    let lock = data_lock(opts)?;
    let data = opts.data.then(|| disk::make_data_volume(DATA_PART_MIB, lock.as_ref())).transpose()?;
    let bytes = usb::build_image_with(&files, USB_IMAGE_MIB, logs.as_ref(), data.as_deref())?;
    if let Some(parent) = img.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    fs::write(img, &bytes).map_err(|e| format!("{}: {e}", img.display()))?;
    let mut parts = "GPT + FAT32 ESP".to_owned();
    if opts.logs {
        parts += &format!(" + {} ({LOG_RECORDS} x {} KiB record files)", usb::LOG_PART_NAME, LOG_RECORD_BYTES >> 10);
    }
    if opts.data {
        let how = match &lock {
            Some(l) => format!(", encrypted: Argon2id {} KiB, t = {}, p = {}", l.params.m_kib, l.params.t, l.params.p),
            None => String::new(),
        };
        parts += &format!(" + {} ({DATA_PART_MIB} MiB AetherionFS{how})", usb::DATA_PART_NAME);
    }
    println!("xtask: image  {} ({} MiB, {parts}, UEFI only)", img.display(), bytes.len() >> 20);
    Ok(())
}

// --------------------------------------------------------------------------
// QEMU
// --------------------------------------------------------------------------

/// What QEMU boots from.
enum Media<'a> {
    /// The ISO as a CD-ROM.
    Iso(&'a Path),
    /// A raw disk image as a USB mass-storage stick on an xHCI controller,
    /// the way a real desktop boots a flashed stick.
    Usb(&'a Path),
}

fn find_firmware(env: &str, candidates: &[&str]) -> Result<PathBuf> {
    if let Some(p) = std::env::var_os(env) {
        return Ok(PathBuf::from(p));
    }
    candidates
        .iter()
        .map(PathBuf::from)
        .find(|p| p.exists())
        .ok_or_else(|| format!("no OVMF firmware found (tried {candidates:?}); `sudo apt install ovmf` or set {env}"))
}

fn kvm_usable() -> bool {
    fs::OpenOptions::new().read(true).write(true).open("/dev/kvm").is_ok()
}

/// QEMU invocation for `media`: q35, OVMF pflash, UEFI CD or USB boot,
/// serial on stdio.
fn qemu_command(opts: &Opts, media: &Media<'_>) -> Result<Command> {
    let code = find_firmware(
        "OVMF_CODE",
        &[
            "/usr/share/OVMF/OVMF_CODE_4M.fd",
            "/usr/share/OVMF/OVMF_CODE.fd",
            "/usr/share/edk2/x64/OVMF_CODE.4m.fd",
            "/usr/share/edk2/ovmf/OVMF_CODE.fd",
        ],
    )?;
    let vars_template = find_firmware(
        "OVMF_VARS",
        &[
            "/usr/share/OVMF/OVMF_VARS_4M.fd",
            "/usr/share/OVMF/OVMF_VARS.fd",
            "/usr/share/edk2/x64/OVMF_VARS.4m.fd",
            "/usr/share/edk2/ovmf/OVMF_VARS.fd",
        ],
    )?;
    // OVMF writes NVRAM; give it a private copy, fresh every run.
    let vars = out_dir().join("OVMF_VARS.fd");
    copy(&vars_template, &vars)?;

    let qemu = std::env::var_os("QEMU").unwrap_or_else(|| "qemu-system-x86_64".into());
    let mut cmd = Command::new(qemu);
    let memory = opts.memory.as_deref().unwrap_or("512M");
    let smp = opts.smp.as_deref().unwrap_or("4");
    cmd.args(["-machine", "q35", "-m", memory, "-smp", smp])
        .args(["-no-reboot", "-serial", "stdio"])
        .arg("-drive")
        .arg(format!("if=pflash,format=raw,unit=0,readonly=on,file={}", code.display()))
        .arg("-drive")
        .arg(format!("if=pflash,format=raw,unit=1,file={}", vars.display()));
    match media {
        Media::Iso(iso) => {
            // The CD is boot entry 0: with a NIC attached, OVMF would
            // otherwise try a PXE boot through its own virtio-net driver
            // first, and under KVM its DHCP wait runs in real time (the
            // mesh self-tests timed out before the kernel started).
            cmd.arg("-drive")
                .arg(format!(
                    "file={},if=none,id=boot-cd,media=cdrom,format=raw,readonly=on",
                    iso.display().to_string().replace(',', ",,")
                ))
                .args(["-device", "ide-cd,drive=boot-cd,bootindex=0"]);
        }
        Media::Usb(img) => {
            // On port 2: port 1 is left for a second stick (the usb
            // self-test's decoy), so the boot stick is not the first one
            // enumerated.
            cmd.arg("-drive").arg(format!("if=none,id=stick,format=raw,file={}", img.display())).args([
                "-device",
                "qemu-xhci,id=xhci",
                "-device",
                "usb-storage,bus=xhci.0,port=2,drive=stick,bootindex=0",
            ]);
        }
    }

    let cpu_suffix = format!(
        "{}{}",
        if opts.no_la57 { ",la57=off" } else { "" },
        // Hide x2APIC from CPUID (as AGESA's "xAPIC mode" does): the frame
        // falls back to the xAPIC MMIO page.
        if opts.no_x2apic { ",-x2apic" } else { "" }
    );
    if !opts.no_kvm && kvm_usable() {
        cmd.args(["-enable-kvm", "-cpu"]).arg(format!("host{cpu_suffix}"));
    } else {
        if !opts.no_kvm {
            eprintln!(
                "xtask: /dev/kvm not accessible, using TCG (slow). Fix: `sudo usermod -aG kvm $USER`, then restart WSL (`wsl --shutdown`)."
            );
        }
        // TCG's `max` model implements AVX2/BMI/FMA (x86-64-v3), LA57 and 1G pages.
        cmd.arg("-cpu").arg(format!("max{cpu_suffix}"));
    }
    if opts.selftest.is_some() {
        // Lets the kernel report its outcome as QEMU's exit status: (code << 1) | 1.
        cmd.args(["-device", "isa-debug-exit,iobase=0xf4,iosize=0x04"]);
    }
    if opts.headless {
        cmd.args(["-display", "none"]);
    }
    // QEMU's AMD IOMMU remaps interrupts only with the split irqchip under
    // KVM (`intremap=on` is refused with the in-kernel one; `auto` turns it
    // off there): every AMD self-test runs with remapping, as the target
    // board does, so its drivers' MSI / MSI-X go through IRTEs.
    if opts.qemu_extra.iter().any(|a| a.to_string_lossy().contains("intremap=on")) {
        cmd.args(["-machine", "kernel-irqchip=split"]);
    }
    cmd.args(&opts.qemu_extra);
    Ok(cmd)
}

fn run(opts: &Opts) -> Result {
    let (iso, img);
    let media = if opts.usb {
        img = out_dir().join(USB_IMAGE);
        usb_image(opts, &img)?;
        Media::Usb(&img)
    } else {
        iso = self::iso(opts)?;
        Media::Iso(&iso)
    };
    let mut cmd = qemu_command(opts, &media)?;
    if opts.linux {
        let img = out_dir().join("linux.img");
        disk::make_linux_disk(&img, LINUX_DISK_MIB)?;
        // A raw namespace 2 for /dev/nvme-lane (contents not kept).
        let lane = out_dir().join("lane.img");
        let file = fs::File::create(&lane).map_err(|e| format!("{}: {e}", lane.display()))?;
        file.set_len(16 << 20).map_err(|e| e.to_string())?;
        // A raw namespace 3: the KV-cache cold tier (contents not kept).
        let kv = out_dir().join("kv.img");
        let file = fs::File::create(&kv).map_err(|e| format!("{}: {e}", kv.display()))?;
        file.set_len(16 << 20).map_err(|e| e.to_string())?;
        cmd.args(["-device", "intel-iommu"]).args(nvme_args(&img, Some(&lane), Some(&kv)));
    }
    println!("xtask: booting (close the QEMU window or press Ctrl-C to stop)");
    let st = cmd.status().map_err(|e| format!("failed to spawn QEMU: {e}"))?;
    match (opts.selftest.is_some(), st.code()) {
        (true, Some(code)) => {
            println!("xtask: QEMU exited with {code} ({})", describe_exit(code));
            Ok(())
        }
        _ if st.success() => Ok(()),
        _ => Err(format!("QEMU exited with {st}")),
    }
}

// --------------------------------------------------------------------------
// Boot self-tests
// --------------------------------------------------------------------------

/// Kernel `Outcome` codes (aetherion-kernel/src/main.rs) as QEMU exit statuses.
const EXIT_FINISHED: i32 = (0x10 << 1) | 1;
const EXIT_TRAP_DUMPED: i32 = (0x11 << 1) | 1;
const EXIT_PANICKED: i32 = (0x12 << 1) | 1;

fn describe_exit(code: i32) -> &'static str {
    match code {
        EXIT_FINISHED => "kernel finished",
        EXIT_TRAP_DUMPED => "fatal CPU exception caught and dumped",
        EXIT_PANICKED => "kernel panic",
        0 => "VM reset/shutdown (triple fault, or a reboot the test asked for)",
        _ => "unexpected",
    }
}

#[derive(Clone, Copy)]
struct SelfTest {
    name: &'static str,
    /// Kernel feature `selftest-<feature>`.
    feature: &'static str,
    /// Guest RAM (4G gives 1 GiB-aligned free RAM above the PCI hole).
    memory: &'static str,
    /// Hide LA57 from the guest to exercise 4-level paging.
    no_la57: bool,
    /// QEMU `-smp` value.
    smp: &'static str,
    /// Extra QEMU arguments (devices).
    qemu: &'static [&'static str],
    exit: i32,
    /// Substrings that must appear in the (ANSI-stripped) serial log.
    expect: &'static [&'static str],
    /// Attach a fresh NVMe disk image of this many MiB (0: none).
    disk_mib: u64,
    /// The image holds the Linux userland (`cargo xtask disk`), not zeroes.
    linux: bool,
    /// When not empty: boot a second time on the same disk image; that
    /// log must contain these.
    reboot_expect: &'static [&'static str],
    /// Screenshot `gpu0` over QMP when the guest prints
    /// [`screen::READY`] and check it against the drawn pattern.
    screenshot: bool,
    /// Attach a raw NVMe namespace 2 of this many MiB for bypass lanes (0: none).
    lane_mib: u64,
    /// Attach a raw NVMe namespace 3 of this many MiB as the KV-cache cold
    /// tier (0: none; needs `lane_mib`).
    kv_mib: u64,
    /// Boot the raw USB image (`cargo xtask usb-image`) from an emulated
    /// xHCI USB stick instead of the ISO; the log's RTC date must be the
    /// host's UTC date.
    usb: bool,
    /// Hide x2APIC from the guest's CPUID (`-cpu ...,-x2apic`): the xAPIC
    /// MMIO fallback drives every local APIC.
    no_x2apic: bool,
    /// Inject keyboard + mouse input over QMP whenever the guest prints
    /// [`screen::HID_READY`].
    hid_input: bool,
    /// Ship a fresh Linux userland image as the root module (no NVMe):
    /// both boots must report its BLAKE3 unchanged, and the boot medium must
    /// hash the same after them.
    ramroot: bool,
    /// (USB boots) Attach a second, bootable stick on the port before the
    /// boot stick: the same files plus one, so another GPT disk GUID. The
    /// kernel must pick the boot stick by GUID, and both images must hash
    /// the same after the run.
    decoy_stick: bool,
    /// (USB boots, issue #27b) Both sticks carry the `SOVLOGS` partition
    /// (`--logs`), the Linux image is the RAM root and the NVMe image
    /// (`disk_mib`) is a foreign drive filled with a pattern. Instead of
    /// whole-medium digests: every byte that changed on the boot stick lies
    /// inside its record files and `RECORD00.LOG` holds what `lxtest logs`
    /// wrote on the last boot; the decoy and the NVMe drive are unchanged.
    logs: bool,
}

const fn case(name: &'static str, exit: i32, expect: &'static [&'static str]) -> SelfTest {
    SelfTest {
        name,
        feature: name,
        memory: "512M",
        no_la57: false,
        smp: "4",
        qemu: &[],
        exit,
        expect,
        disk_mib: 0,
        linux: false,
        reboot_expect: &[],
        screenshot: false,
        lane_mib: 0,
        kv_mib: 0,
        usb: false,
        no_x2apic: false,
        hid_input: false,
        ramroot: false,
        decoy_stick: false,
        logs: false,
    }
}

const PAGING_EXPECT: &[&str] = &[
    "fresh 4K/2M/1G blocks read zero, a released frame came back zeroed",
    "selftest: paging OK",
    "selftest: 4K page mapped",
    "selftest: 2M page mapped",
    "selftest: 1 GiB page mapped and unmapped",
    "reused 1000x",
    "empty page tables freed, no leaks, no ownership conflicts",
    "stack guard pages unmapped",
];

const AGENTS_EXPECT: &[&str] = &[
    "raw context switch round trip preserved rbx/rbp/r12-r15",
    "DENIED (cpu budget exhausted)",
    "CR3 switched per process, rbx/rbp/r12-r15 preserved",
    "revoked alpha's cap -> stale",
    "process roots freed",
    "selftest: agents OK",
    BOOT_COMPLETE,
];

const SMP_EXPECT: &[&str] = &[
    "IOMMU: unavailable",
    "x2apic      BSP apic id 0",
    "via ACPI PM timer",
    "4/4 CPUs online via Limine MP",
    "4 CPUs online, each with its own GDT, TSS (RSP0 + IST1-3) and GS base",
    "x2APIC timer ticking on every CPU",
    "selftest: x2APIC IPIs + TLB shootdowns: 3 runs, the third left every count as the second",
    "IPIs delivered: 10 per CPU",
    "exception/frame vectors refused",
    "TLB shootdown: 3 AP(s) dropped the stale translation",
    "IRQ-safe spinlock: 4 CPUs",
    "no IOMMU: bus mastering for edu",
    "2 thread(s)/core",
    "SMT siblings: (0,1) (2,3)",
    "selftest: smp OK",
    BOOT_COMPLETE,
];

/// The SMP self-test with x2APIC hidden from CPUID: every local APIC runs
/// through the frame's xAPIC MMIO page.
const XAPIC_EXPECT: &[&str] = &[
    "xapic       BSP apic id 0",
    "CPUID has no x2APIC: xAPIC MMIO page 0xfee00000",
    "timer       xAPIC timer",
    "via ACPI PM timer",
    "4/4 CPUs online via Limine MP (xAPIC MMIO, one shared UC page)",
    "4 CPUs online, each with its own GDT, TSS (RSP0 + IST1-3) and GS base",
    "xAPIC timer ticking on every CPU",
    "IPIs delivered: 10 per CPU",
    "exception/frame vectors refused",
    "TLB shootdown: 3 AP(s) dropped the stale translation",
    "selftest: xAPIC IPIs + TLB shootdowns: 3 runs, the third left every count as the second",
    "zero leaks",
    "selftest: xAPIC MMIO page 0xfee00000 claimed by the frame (UC, rw-, NX); every ICR send completed",
    "IRQ-safe spinlock: 4 CPUs",
    "SMT siblings: (0,1) (2,3)",
    "selftest: smp OK",
    BOOT_COMPLETE,
];

const IRQ_REMAP_EXPECT: &[&str] = &[
    "default-deny on 1 unit(s)",
    "interrupt remapping on (32-bit xAPIC entries; every other device's interrupts aborted)",
    "selftest: irq remap: AMD-Vi interrupt remapping on 1 unit(s)",
    "DMA-wrote 5 forged MSIs to 0xfee",
    "all aborted, no CPU interrupted",
    "edu MSI = remapped message (address 0xfee00000, data = index 0)",
    "; a forged index",
    "0 frames leaked",
    "e1000e MSI-X entry 0 remapped (index 1) and delivered; masked -> entry gone",
    "selftest: irq remap: IOMMU event log: ",
    "selftest: irq-remap OK",
    "  iommu       AMD-Vi default-deny on 1 unit(s), interrupts remapped",
    BOOT_COMPLETE,
];

const IOMMU_EXPECT: &[&str] = &[
    "default-deny on 1 unit(s)",
    "enforcing",
    "BAR0 0x",
    "default deny: edu DMA write to RAM",
    "RAM unchanged",
    "default deny: edu DMA read of RAM",
    "64 bytes copied, 0 faults",
    "device write blocked",
    "detached: DMA to IOVA",
    "edu MSI vector",
    "e1000e 0000:00:02.0 MSI-X entry 0",
    "selftest: iommu invalidation: ",
    "selftest: iommu OK",
    // The inventory reports the blocked DMA of the run (none IVMD-covered:
    // QEMU's IVRS declares no IVMD).
    "  dma faults  ",
    " blocked since boot",
    BOOT_COMPLETE,
];

const RING_EXPECT: &[&str] = &[
    "ring 3      SYSCALL/SYSRET on 4/4 CPUs",
    "selftest: ring SPSC 200000 x 64 B payloads cpu1 -> cpu2",
    "zero-copy;",
    "selftest: ring capabilities: wrong agent/right/handle refused, revocation stops every endpoint, all audited",
    "selftest: ring MPSC 3 producers (cpu1-3) -> cpu0: 120000 entries",
    "per-producer FIFO kept",
    "selftest: ring OK",
    BOOT_COMPLETE,
];

const BUS_EXPECT: &[&str] = &[
    "ipc         dominion-ring (lock-free SPSC/MPSC, capability-gated); intent bus: namespaces file, window, agent, sys, app",
    "file.open",
    "selftest: bus 5000 file.open intents app@cpu1 -> fs@cpu2",
    "messages read in place, every reply checked",
    "rogue 2 refusals audited",
    "selftest: bus sys.status -> 4 CPUs online",
    "selftest: bus OK",
    BOOT_COMPLETE,
];

const USER_EXPECT: &[&str] = &[
    "ring 3      SYSCALL/SYSRET on 4/4 CPUs",
    "selftest: cpu0 20000 SYSCALL/SYSRET round trips",
    "selftest: cpu1 20000 SYSCALL/SYSRET round trips",
    "selftest: a rewritten RCX/R11/RFLAGS came back exactly via IRETQ, a plain return via SYSRETQ",
    "selftest: Ring 3 produced 1000 SQEs into a shared SPSC ring",
    "SMEP on, SMAP on, UMIP on; RSP0 per CPU",
    "selftest: user faults -> exits: kernel read #PF(5), cli #GP, sgdt #GP (UMIP), code write #PF(7), NX stack #PF(0x15), unmapped #PF(0x14)",
    "selftest: Ring 3 spin loop preempted 5x by the x2APIC timer and resumed",
    "reserved: map refused, RIP 0x",
    "; SS reloaded on ",
    "selftest: address space dropped",
    "selftest: user OK",
    BOOT_COMPLETE,
];

const fn smp_case(
    name: &'static str,
    feature: &'static str,
    no_la57: bool,
    expect: &'static [&'static str],
) -> SelfTest {
    SelfTest {
        name,
        feature,
        memory: "512M",
        no_la57,
        smp: "4",
        qemu: &[],
        exit: EXIT_FINISHED,
        expect,
        disk_mib: 0,
        linux: false,
        reboot_expect: &[],
        screenshot: false,
        lane_mib: 0,
        kv_mib: 0,
        usb: false,
        no_x2apic: false,
        hid_input: false,
        ramroot: false,
        decoy_stick: false,
        logs: false,
    }
}

const NVME_EXPECT: &[&str] = &[
    "ns1 holds no AetherionFS volume (not formatting)",
    "confined to IOMMU domain",
    "blocked by the IOMMU, page unchanged",
    "selftest: multi-queue I/O: 4 CPUs",
    "MSI-X landed on each queue's CPU",
    "selftest: AetherionFS formatted on ns1",
    "selftest: wrote /selftest/marker and /selftest/data.bin",
    "open(WRITE) -13, snapshot 'pre-agent' #1, rollback -13, forged handle -13; 3 refusals audited",
    "read -> Corrupt (BLAKE3 mismatch), scrub found it",
    "every file restored and verified",
    "and re-attached (new domain",
    "selftest: nvme boot 1 OK",
    BOOT_COMPLETE,
];

const NVME_REBOOT_EXPECT: &[&str] = &[
    "aetherionfs mounted ns1",
    "served by agent 'cherub-fs'",
    "selftest: persistence across reboot",
    // No TPM under QEMU: the machine key (and so the volume key) is per boot.
    "refused as Tampered, re-attested under this boot's key",
    "selftest: nvme boot 2 OK",
    BOOT_COMPLETE,
];

/// Size of Linux userland images.
const LINUX_DISK_MIB: u64 = 64;

const LINUX_EXPECT: &[&str] = &[
    "aetherionfs mounted ns1",
    "linux       personality agent",
    "selftest: linux refused: /etc/motd -> ENOEXEC (-8), W+X segment -> EACCES (-13), /bin/none -> ENOENT (-2), no volume rights -> EACCES (-13)",
    "init: Aetherion Linux personality up",
    "init: run 1 (counter persisted in /var/boot-count on AetherionFS)",
    "rc: hello from /bin/sh, a static musl binary on AetherionFS",
    "Welcome to Aetherion: unmodified Linux binaries on a framekernel.",
    "suite: proc           ok",
    "suite: futex-threads  ok",
    "suite: futex-wake-op  ok   3001 atomic updates beside ",
    "suite: preemption     ok",
    "suite: spawn-exec     ok",
    "suite: pipes          ok",
    "suite: process-groups ok   a child inherits the group (setpgid after its exec: EACCES), one in its own group ends by kill(-pgid), then ESRCH",
    "suite: file-modes     ok   std::fs::copy of 20000 bytes kept mode 0640",
    "suite: eventfd        ok   20 epoll wake-ups from another thread's write, at most 1 past one tick (",
    "suite: timerfd        ok   periodic 10 ms: ",
    "suite: epoll          ok   ADD woke a blocked waiter in ",
    "EPOLLET 1,0,1,0; idle ET wait ",
    "suite: stack-overflow ok   a thread's stack overflow is reported by Rust's SIGSEGV handler on its alternate stack, then SIGABRT",
    "suite: all 18 tests passed",
    "1 4 32",
    "init: /etc/rc finished: exit status: 0",
    "selftest: linux run 1: /sbin/init exit code 0",
    "read-only program pages prefilled at exec, ",
    "init: run 2 (counter persisted",
    "selftest: linux run 2: /sbin/init exit code 0",
    "zero leaks",
    "lxtest-cputime: spun ",
    "cpu line = sum of the cpuN lines, each CPU's ticks = elapsed, CPUs' user time = this process's, others ",
    "nt-test: scope snapshot ",
    "5 changes inside and 2 outside, rolled back; scope digest equal, outside untouched",
    "nt-test: scope caps: child scope READ -> the child cannot write; RESTRICT drops WRITE for good",
    "nt-test: scope bus: sys.status = ",
    "selftest: scope run 3: nt-test scope",
    "selftest: scope third run left every count as the second: zero leaks",
    "nt-test: faults: PROT_NONE read -> SIGSEGV SEGV_ACCERR at the address (REG_TRAPNO 14, CR2), resumed past it; unmapped -> SEGV_MAPERR; read-only store -> SEGV_ACCERR (write in REG_ERR); ud2 -> SIGILL ILL_ILLOPN; int3 -> SIGTRAP SI_KERNEL; a fault inside the handler -> killed by SIGSEGV; the top user page 0x7ffffffff000 refused (MAP_FIXED, NOREPLACE: ENOMEM, a hint lands below); rt_sigreturn to 2^47 -> killed by SIGSEGV",
    "selftest: faults run 3: nt-test faults exit 0, 10 fault signals delivered to handlers, 2 children killed by SIGSEGV",
    "cannot resume at rip 0x800000000000: killed by signal 11",
    "selftest: faults third run left every count as the second: zero leaks",
    "nt-test: abi: madvise/msync/mincore ENOMEM over holes and the null page, mmap_min_addr 65536 (MAP_FIXED below: EPERM), preadv2/pwritev2, utimensat/futimens mtimes, membarrier, close_range, epoll_pwait2, sendmmsg/recvmmsg, MDWE; MemTotal",
    "selftest: abi run 3: nt-test abi exit 0, MemTotal",
    "selftest: abi third run left every count as the second: zero leaks",
    "nt-test: inet: TCP echo with a child on an ephemeral 127.0.0.1 port (epoll), non-blocking connect EINPROGRESS + SO_ERROR, ECONNREFUSED, UDP sendmmsg/recvmmsg with sources, localhost from /etc/hosts, ENETUNREACH without a provider, no IPv6",
    "selftest: inet run 3: nt-test inet exit 0, no socket, port or epoll watch left",
    "selftest: inet third run left every count as the second: zero leaks",
    "nt-test: links: ln -s + readlink, a versioned install run through its link and moved by rename, `..` after a link physical, dangling link lstat, ELOOP (loop, O_NOFOLLOW), readlink EINVAL, /lib/libc.musl-x86_64.so.1 -> ld-musl-x86_64.so.1 runs /bin/musl-dyn; hard links: hard_link + link + linkat (AT_SYMLINK_FOLLOW, AT_EMPTY_PATH) one inode with st_nlink 5, kept until the last name, a program run through its second name, EEXIST, EPERM (directory), EXDEV (/proc)",
    "selftest: links run 3: nt-test links exit 0",
    "selftest: links third run left every count as the second: zero leaks",
    "nt-test: landlock: ABI 3, refusals (ENOMSG, E2BIG, EINVAL, EBADFD); PR_SET_NO_NEW_PRIVS (EINVAL on bad arguments) set, read back (NoNewPrivs: 1), never cleared and kept across execve before landlock_restrict_self; restricted to two read-write directories + /bin read-only: writes inside, EACCES outside, on /bin and through a link out, rename across scopes EXDEV, stat anywhere, /proc kept; LIST + SCOPE_PATH name 3 scopes; a program it runs is restricted; a second layer and RESTRICT_DIRS only narrow",
    "selftest: landlock run 3: nt-test landlock exit 0",
    "selftest: landlock third run left every count as the second: zero leaks",
    "nt-test: locks: F_GETLK -> F_UNLCK on a free byte (SQLite's WAL probe), F_SETLK read/write/unlock, a child sees the parent's lock (l_pid) and EAGAIN, its F_SETLKW woken by the parent's close, OFD locks (l_pid -1) released on last close",
    "selftest: locks run 3: nt-test locks exit 0, no record lock or waiter left",
    "selftest: locks third run left every count as the second: zero leaks",
    "nt-test: signals: pty SIGWINCH + ^C to handlers, kill(self) handled before it returns, SIGCHLD (CLD_EXITED, pid, status), EINTR without and a restarted read with SA_RESTART, rt_sigsuspend EINTR + old mask, rt_sigpending + rt_sigtimedwait (SI_TKILL, EAGAIN), tgkill to a thread",
    "selftest: signals run 3: nt-test signals exit 0",
    "selftest: signals third run left every count as the second: zero leaks",
    "nt-test: mremap: grown in place, ENOMEM next to a neighbour without MREMAP_MAYMOVE, moved with its pages (contents kept, tail zero, old range unmapped), shrunk in place, MREMAP_FIXED onto a mapping (replaced), refusals (FIXED without MAYMOVE, DONTUNMAP, overlap: EINVAL; unmapped: EFAULT); musl realloc of a Vec 256 KiB -> 16 MiB in ",
    "selftest: mremap run 3: nt-test mremap exit 0, ",
    "selftest: mremap third run left every count as the second: zero leaks",
    "nt-test: shfutex: MAP_SHARED|MAP_ANONYMOUS futex: child woken by the parent (wake call ",
    "selftest: shfutex run 3: nt-test shfutex exit 0, ",
    "selftest: shfutex third run left every count as the second: zero leaks",
    "nt-test: unlinked: open -> unlink -> mmap(MAP_SHARED) (st_nlink 0, pread/pwrite coherent); MAP_FIXED at 0x7ffe0000 over nothing, anonymous rw and PROT_NONE; a new file at the old path is another file; the unlinked descriptor passed over SCM_RIGHTS maps the same pages in a forked child",
    "selftest: unlinked run 3: nt-test unlinked exit 0, both unlinked files released (0 orphans on the volume)",
    "selftest: unlinked third run left every count as the second: zero leaks",
    "nt-test: wait: waitid P_PID collects a spawned command (WNOWAIT first: SIGCHLD CLD_EXITED pid status 42), WNOHANG -> si_pid 0, a blocking waitid slept ",
    "selftest: wait run 3: nt-test wait exit 0, every child reaped by waitid",
    "selftest: wait third run left every count as the second: zero leaks",
    "musl-dyn: loaded  ok   program at 0x555555550000, ld-musl at 0x7f0000000000",
    "musl-dyn: tls     ok   main + 8 threads, each from the initialiser on its own",
    "musl-dyn: unwind  ok   panic caught by catch_unwind (libunwind via dl_iterate_phdr)",
    "musl-dyn: files   ok",
    "musl-dyn: spawn   ok   /bin/musl-dyn child exit 0 (TLS + unwinding; code at 0x5555",
    "musl-dyn: ld-musl ok   /lib/ld-musl-x86_64.so.1 /bin/musl-dyn child exit 0 (TLS + unwinding; ld-musl mapped the program at ",
    "musl-dyn: all 6 checks passed",
    "selftest: musl-dyn run 3: /bin/musl-dyn through /lib/ld-musl-x86_64.so.1 exit 0",
    "selftest: musl-dyn third run left every count as the second: zero leaks",
    "nt-test: big: 128 MiB program, marker + 16 samples read, write(2) from unfilled pages, VmRSS ",
    "selftest: big run 3: ntbig big (128 MiB program) exit 0 in ",
    "page fills of 64 KiB, none failed, nothing prefilled, no backing left; ",
    " on pooled fill buffers",
    "0 address spaces, 0 epoll watches; ",
    "selftest: big third run left every count as the second: zero leaks",
    "selftest: linux OK",
    BOOT_COMPLETE,
];

const LINUX_REBOOT_EXPECT: &[&str] = &[
    "init: run 3 (counter persisted",
    "init: run 4 (counter persisted",
    "suite: all 18 tests passed",
    "lxtest-cputime: spun ",
    "selftest: scope third run left every count as the second: zero leaks",
    "selftest: faults third run left every count as the second: zero leaks",
    "selftest: abi third run left every count as the second: zero leaks",
    "selftest: inet third run left every count as the second: zero leaks",
    "selftest: links third run left every count as the second: zero leaks",
    "selftest: landlock third run left every count as the second: zero leaks",
    "selftest: locks third run left every count as the second: zero leaks",
    "nt-test: signals: pty SIGWINCH + ^C to handlers, kill(self) handled before it returns, SIGCHLD (CLD_EXITED, pid, status), EINTR without and a restarted read with SA_RESTART, rt_sigsuspend EINTR + old mask, rt_sigpending + rt_sigtimedwait (SI_TKILL, EAGAIN), tgkill to a thread",
    "selftest: signals run 3: nt-test signals exit 0",
    "selftest: signals third run left every count as the second: zero leaks",
    "selftest: mremap third run left every count as the second: zero leaks",
    "selftest: shfutex third run left every count as the second: zero leaks",
    "selftest: unlinked third run left every count as the second: zero leaks",
    "selftest: wait third run left every count as the second: zero leaks",
    "selftest: musl-dyn third run left every count as the second: zero leaks",
    "selftest: big third run left every count as the second: zero leaks",
    "selftest: linux OK",
    BOOT_COMPLETE,
];

/// The Linux userland on NVMe behind the IOMMU `qemu` adds, booted twice
/// (the boot counter on AetherionFS must survive).
/// Every boot of a `ramroot` case starts from the same untouched module:
/// the boot counter is at 1 again and the `/tmp` marker is gone.
const RAMROOT_EXPECT: &[&str] = &[
    "storage     no NVMe controller",
    "rootfs.img in RAM (volatile, ",
    "writes stay in RAM, the module is never written",
    "linux       personality agent",
    "selftest: ramroot root = module ",
    "/tmp/ramroot-marker absent at boot",
    "init: run 1 (counter persisted in /var/boot-count on AetherionFS)",
    "suite: file-modes     ok   std::fs::copy of 20000 bytes kept mode 0640",
    "suite: all 18 tests passed",
    "lxtest-ramroot: run 1: /tmp/ramroot-marker absent at start; written and read back",
    "init: run 2 (counter persisted",
    "lxtest-ramroot: run 2: /tmp/ramroot-marker present (this boot) at start; written and read back",
    "init: run 3 (counter persisted",
    "lxtest-ramroot: run 3: /tmp/ramroot-marker present (this boot) at start; written and read back",
    "selftest: ramroot third run left every count as the second: zero leaks",
    "nt-test: scope snapshot ",
    "5 changes inside and 2 outside, rolled back; scope digest equal, outside untouched",
    "nt-test: scope caps: child scope READ -> the child cannot write; RESTRICT drops WRITE for good",
    "nt-test: scope bus: sys.status = ",
    "selftest: scope run 3: nt-test scope",
    "selftest: scope third run left every count as the second: zero leaks",
    "unchanged after writes and a commit",
    "selftest: ramroot OK",
    "  root        AetherionFS on module ",
    BOOT_COMPLETE,
];

/// The Linux image as a Limine root module in RAM, no NVMe, under the IOMMU
/// `qemu` names; booted from the USB image (`usb`) or the ISO, twice.
const fn ramroot_case(name: &'static str, qemu: &'static [&'static str], usb: bool) -> SelfTest {
    SelfTest {
        qemu,
        feature: "ramroot",
        memory: "1G",
        usb,
        ramroot: true,
        decoy_stick: false,
        logs: false,
        reboot_expect: RAMROOT_EXPECT,
        ..case(name, EXIT_FINISHED, RAMROOT_EXPECT)
    }
}

const fn linux_case(name: &'static str, qemu: &'static [&'static str], no_la57: bool) -> SelfTest {
    SelfTest {
        name,
        feature: "linux",
        memory: "512M",
        no_la57,
        smp: "4",
        qemu,
        exit: EXIT_FINISHED,
        expect: LINUX_EXPECT,
        disk_mib: LINUX_DISK_MIB,
        linux: true,
        reboot_expect: LINUX_REBOOT_EXPECT,
        screenshot: false,
        lane_mib: 0,
        kv_mib: 0,
        usb: false,
        no_x2apic: false,
        hid_input: false,
        ramroot: false,
        decoy_stick: false,
        logs: false,
    }
}

const COMPAT_EXPECT: &[&str] = &[
    "nt-test: wow64: int $0x80 from 64- and 32-bit code, set_thread_area slot 12 -> FS 0x63, LDT entry 0 -> GS 0x07",
    "and resumed in 32-bit code through rt_sigreturn",
    "a forked child ran it again (slot 13, inherited LDT)",
    "forged rt_sigreturn CS 0x08 and 0x23 above 4 GiB killed by SIGSEGV",
    "selftest: wow64 run 3: nt-test wow64 exit 0",
    "selftest: wow64 third run left every count as the second: zero leaks",
    "nt-test: wx: W+X refused by default (mmap, mprotect, a child EPERM), PR_AETHERION_WX enabled",
    "returned 42, rewritten in place 43; shared rwx refused; a child without kind 15 sees rw-, with it rwx (44) and MDWE refusing; execve starts W^X",
    "selftest: wx run 3: nt-test wx exit 0",
    "selftest: wx third run left every count as the second: zero leaks",
    "0 W+X, 0 USER after",
    "nt-test: bigmem: 2.5 GiB of private memory touched and verified",
    "nt-test: bigmem: a child exhausting RAM was OOM-killed (SIGKILL)",
    "selftest: bigmem run 3: nt-test bigmem exit 0",
    "selftest: bigmem third run left every count as the second: zero leaks",
    "selftest: bigmem oom: the second OOM kill left every count as the first: zero leaks",
    "selftest: bigmem frame reserve ",
    " user pages refused, 2 OOM kills, ",
    "nt-test: statfs: / is AetherionFS (",
    "blocks of 4096 bytes, ",
    "fstatfs agrees, /proc reports 0 blocks, a missing path ENOENT",
    "selftest: statfs run 3: nt-test statfs exit 0",
    "selftest: statfs third run left every count as the second: zero leaks",
    "nt-test: procself: lstat /proc/self, /proc/self/exe and /proc/self/cwd are symbolic links, stat follows them; realpath(/proc/self/exe) = /bin/nt-test, realpath(/proc/self/cwd) = the working directory; started by bare name through PATH it finds itself the same way",
    "selftest: procself run 3: nt-test procself exit 0",
    "selftest: procself third run left every count as the second: zero leaks",
    "selftest: compat OK",
    BOOT_COMPLETE,
];

/// WoW64 compatibility (PUI-41..43): the Linux userland on NVMe behind the
/// IOMMU `qemu` adds, 4 GiB of RAM (more than the old 2 GiB per-process
/// cap can hold).
const fn compat_case(name: &'static str, qemu: &'static [&'static str]) -> SelfTest {
    SelfTest {
        name,
        feature: "compat",
        memory: "4G",
        no_la57: false,
        smp: "4",
        qemu,
        exit: EXIT_FINISHED,
        expect: COMPAT_EXPECT,
        disk_mib: LINUX_DISK_MIB,
        linux: true,
        reboot_expect: &[],
        screenshot: false,
        lane_mib: 0,
        kv_mib: 0,
        usb: false,
        no_x2apic: false,
        hid_input: false,
        ramroot: false,
        decoy_stick: false,
        logs: false,
    }
}

const ATTEST_EXPECT: &[&str] = &[
    "attest      PCRs: software bank (no TPM); machine key: per boot",
    "security: iommu ",
    "serves attest.quote/attest.verify/attest.hid_batch",
    "attest cap -> /dev/aetherion-attest",
    "verified independently: nonce, AK, PCR 8",
    "attest.verify: genuine 0, tampered -74 (EBADMSG), wrong nonce -116 (ESTALE); rogue without capability -13",
    "selftest: attest input:",
    "lxtest-enclave: tampered quote -> EBADMSG, wrong nonce -> ESTALE",
    "lxtest-intruder: read its memory: refused",
    "lxtest-intruder: patch its memory: refused",
    "lxtest-intruder: inject keyboard input: refused",
    "lxtest-intruder: 0 attempt(s) got through",
    "signed, chained batches verified; secret intact; ok",
    "selftest: attest run 1: sealed Ring-3 game",
    "selftest: attest run 2: sealed Ring-3 game",
    "selftest: attest run 3: sealed Ring-3 game",
    "selftest: attest third run left every count as the second: zero leaks",
    "selftest: attest OK",
    BOOT_COMPLETE,
];

/// Measured boot + attestation: the Linux userland on NVMe behind the IOMMU
/// `qemu` adds; a sealed Ring-3 game and an intruder (no TPM under QEMU:
/// software PCR bank, per-boot machine key).
const fn attest_case(name: &'static str, qemu: &'static [&'static str]) -> SelfTest {
    SelfTest {
        name,
        feature: "attest",
        memory: "512M",
        no_la57: false,
        smp: "4",
        qemu,
        exit: EXIT_FINISHED,
        expect: ATTEST_EXPECT,
        disk_mib: LINUX_DISK_MIB,
        linux: true,
        reboot_expect: &[],
        screenshot: false,
        lane_mib: 0,
        kv_mib: 0,
        usb: false,
        no_x2apic: false,
        hid_input: false,
        ramroot: false,
        decoy_stick: false,
        logs: false,
    }
}

const EXT_EXPECT: &[&str] = &[
    "serves ext.load/ext.invoke/ext.unload: Wasm MVP integer subset verified before load",
    "selftest: ext packet filter loaded over ext.load (verified, handle",
    "2 passed, 4 dropped (blocked ports, magic, runt)",
    "ext.invoke count -> 4",
    "trapped -62 (ETIME, ExtTrapped audited); heartbeat ticked",
    "no CPU stalled",
    "next host call trapped (fail open), ExtDenied audited",
    "selftest: ext refusals: rogue ext.load -13 (ExtDenied audited)",
    "corrupted / wrong-version modules refused before running",
    "selftest: ext run 1: OK",
    "selftest: ext run 2: OK",
    "selftest: ext run 3: OK",
    "selftest: ext third run left every count as the second: zero leaks",
    "selftest: ext OK",
    BOOT_COMPLETE,
];

const HV_EXPECT: &[&str] = &[
    "serves hv.create/hv.run/hv.destroy",
    "selftest: hv hardware: SVM",
    "selftest: hv guest on Emulated: \"Hello from an Aetherion guest\" printed, CPUID signature checked, VMCALL/VMMCALL hypercalls, exit 5050",
    "selftest: hv rogue guest ReadOutside on",
    "selftest: hv rogue guest WriteCode on",
    "selftest: hv rogue guest ExecData on",
    "selftest: hv rogue guest PortIo on",
    "selftest: hv rogue guest Cr3 on",
    "selftest: hv passthrough: edu",
    "rogue DMA from/to host RAM blocked",
    "host frame unchanged; destroy: bus mastering off, detached",
    "selftest: hv spinning guest on",
    "-EAGAIN at its budget, CPU handed back each time",
    "selftest: hv refusals: rogue hv.create -13 (HvDenied audited)",
    "second passthrough of edu -16",
    "selftest: hv run 1: OK",
    "selftest: hv run 2: OK",
    "selftest: hv run 3: OK",
    "selftest: hv third run left every count as the second: zero leaks",
    "selftest: hv OK",
    BOOT_COMPLETE,
];

/// qemu-xhci with a USB keyboard and mouse (after the IOMMU device).
const XHCI_DEVICES: [&str; 6] =
    ["-device", "qemu-xhci,id=xhci", "-device", "usb-kbd,bus=xhci.0", "-device", "usb-mouse,bus=xhci.0"];

/// qemu-xhci with a (full-speed) usb-hub on root port 1 and a keyboard and
/// a mouse on its ports 1 and 2; the keyboard's id and port are
/// [`screen::HUB_KEYBOARD`]'s (the hot-plug step removes and re-adds it).
const HUB_DEVICES: [&str; 8] = [
    "-device",
    "qemu-xhci,id=xhci",
    "-device",
    "usb-hub,bus=xhci.0,port=1,id=hub0",
    "-device",
    "usb-kbd,bus=xhci.0,port=1.1,id=kbd0",
    "-device",
    "usb-mouse,bus=xhci.0,port=1.2,id=mouse0",
];

const XHCI_EXPECT: &[&str] = &[
    " xHCI ",
    " 1b36:000d: IOMMU domain ",
    "selftest: xhci attest HID source: USB HID boot keyboards + mice (xHCI)",
    "keyboard on port ",
    "mouse on port ",
    "Configured, interrupt-IN endpoints running; the domain maps exactly the driver's",
    "selftest: xhci rings: 300 No Op commands completed; command ring wrapped",
    "selftest: xhci ready for input, run 1",
    "selftest: xhci input: typed \"hi!\\n\" = Linux keys [35, 23, 42, 2, 28]",
    "mouse dx 20 dy -10 + left click",
    "TSC-stamped on arrival (monotonic, 0 clamped) and handed to the attest HID pipeline",
    "selftest: xhci ready for control keys, run 1",
    "selftest: xhci control keys: Ctrl+C -> 0x03, Ctrl+D -> 0x04 (Linux keys [29, 46, 29, 32])",
    "selftest: xhci ready for function keys, run 1",
    "selftest: xhci function keys: LMeta + LShift + F",
    "(usage past 0x65)",
    "selftest: xhci DMA firewall: rogue GET_DESCRIPTOR data stages at kernel page",
    "page unchanged",
    "selftest: xhci run 1: OK",
    "selftest: xhci run 2: OK",
    "selftest: xhci run 3: OK",
    "selftest: xhci third run left every count as the second: zero leaks",
    "selftest: xhci OK",
    "  usb         ",
    "keyboard 0627:0001",
    BOOT_COMPLETE,
];

/// The xHCI + HID self-test under the IOMMU `iommu` names.
const fn xhci_case(name: &'static str, iommu: &'static [&'static str]) -> SelfTest {
    SelfTest { qemu: iommu, feature: "xhci", hid_input: true, ..case(name, EXIT_FINISHED, XHCI_EXPECT) }
}

const DESKTOP_EXPECT: &[&str] = &[
    "gpu         GOP framebuffer ",
    "as simpledrm (/dev/dri/card0, one fixed mode, CPU blits)",
    "selftest: desktop: /dev/dri/card0 = GOP simpledrm, /dev/input from qemu-xhci, terminal on the USB keyboard",
    "desktop: pie     ok   ld-aetherion: auxv ok (AT_BASE, AT_ENTRY, AT_PHDR, AT_PHENT, AT_PAGESZ, AT_RANDOM); entering the program -> pie: hello from a dynamic PIE",
    "desktop: unix    ok   socketpair + SCM_RIGHTS (sealed memfd, pipe, a socket) to a child, named stream + datagram, epoll",
    "desktop: rename  ok",
    "desktop: drm     ok   simpledrm ",
    "flip event frame ",
    "desktop: winsize ok ",
    "TIOCSWINSZ round-trips",
    "desktop: input   ok ",
    "keys [35, 23, 42, 2, 28], dx 20 dy -10 + click), tty line \"hi!\"",
    "lxtest-desktop: ready for control keys",
    // The terminal's echo of Ctrl+C (ECHOCTL), on the console.
    "^C",
    "desktop: ctrl    ok   Ctrl+C ended the foreground child with SIGINT; Ctrl+D on an empty line: end of file",
    "lxtest-desktop: ready for cursor keys (raw, cursor-key mode)",
    // The canonical line's echo (ECHOCTL), on the console.
    "^[[A^[[3~^[[[A^[[1~^[x",
    "desktop: keys    ok   Up, Delete, F1, Home, Alt+x: ESC [ A, ESC [ 3 ~, ESC [ [ A, ESC [ 1 ~, ESC x in a canonical line; raw in cursor-key mode: ESC O A",
    // A shell on a pseudo-terminal, ^D and ^C through the master.
    "desktop: pty     ok   sh on /dev/pts/0: \"echo hi\" echoed and answered (\\r\\n), ^D ended it, master EIO; ^C ended a session leader and its child on /dev/pts/1 with SIGINT; /dev/pts empty again",
    "desktop: run 1: all 9 tests passed",
    // A client's scanout held while two CPUs keep the console draining.
    "selftest: desktop screen: ",
    "scanout untouched, pixel for pixel, while 2 CPUs drained",
    "backlog lines; console repainted on release",
    // A keyboard grab: the injected keys reach the grabber only.
    "nt-test-grab: ready for input, run (keyboard grabbed)",
    "nt-test-grab: ready for control keys (keyboard grabbed)",
    "nt-test: grab: keys [35, 23, 42, 2, 28] and Ctrl+C, Ctrl+D read from the grabbed evdev node only; the terminal read nothing and ^C ended no one",
    "nt-test: shared file: two MAP_SHARED views, read/write coherent, a child's store seen, written back by fsync",
    "nt-test: shared memfd: MAP_SHARED view coherent with read(), shared with a child through its stdin",
    "selftest: desktop run 1: OK",
    "desktop: run 2: all 9 tests passed",
    "selftest: desktop run 2: OK",
    "desktop: run 3: all 9 tests passed",
    "selftest: desktop run 3: OK",
    "selftest: desktop third run left every count as the second: zero leaks",
    "selftest: desktop OK",
    BOOT_COMPLETE,
];

const HUB_EXPECT: &[&str] = &[
    " xHCI ",
    " 1b36:000d: IOMMU domain ",
    "selftest: hub attach: full-speed hub ",
    "status-change endpoint running, slot context given Hub + ",
    "(slot ",
    "route 0x1) and mouse at ",
    "route 0x2), full-speed, no TT: Configured, interrupt-IN endpoints running; the domain maps exactly the driver's",
    "selftest: hub ready for unplug, run 1",
    "selftest: hub ready for replug, run 1",
    "selftest: hub hot plug: keyboard at ",
    "removed over QMP (slot released, ",
    "untouched) and added back (",
    "hub port change(s) reported",
    "lxtest-hub: ready for input, run (evdev + tty)",
    "hub: input   ok ",
    "keys [35, 23, 42, 2, 28], dx 20 dy -10 + click), tty line \"hi!\"",
    "lxtest-hub: ready for control keys",
    "hub: ctrl    ok   Ctrl+C ended the foreground child with SIGINT; Ctrl+D on an empty line: end of file",
    "hub: run 1: all 2 tests passed",
    "selftest: hub DMA firewall: rogue GET_DESCRIPTOR data stage through the keyboard behind the hub at kernel page ",
    "page unchanged",
    "selftest: hub run 1: OK",
    "selftest: hub ready for unplug, run 2",
    "hub: run 2: all 2 tests passed",
    "selftest: hub run 2: OK",
    "selftest: hub ready for unplug, run 3",
    "hub: run 3: all 2 tests passed",
    "selftest: hub run 3: OK",
    "selftest: hub third run left every count as the second: zero leaks",
    "selftest: hub OK",
    "(1 hub(s), 2 device(s) behind them)",
    BOOT_COMPLETE,
];

/// USB2 hub enumeration and hot plug: the Linux image on NVMe behind the
/// IOMMU `iommu` names, a qemu-xhci with a usb-hub and a keyboard + mouse
/// behind it ([`HUB_DEVICES`]), input injected and the keyboard unplugged /
/// replugged over QMP.
const fn hub_case(name: &'static str, iommu: &'static [&'static str]) -> SelfTest {
    SelfTest {
        qemu: iommu,
        feature: "hub",
        disk_mib: LINUX_DISK_MIB,
        linux: true,
        hid_input: true,
        ..case(name, EXIT_FINISHED, HUB_EXPECT)
    }
}

/// The OS-ready ABI from Ring 3 on a desktop-shaped VM: the Linux image on
/// NVMe behind the IOMMU `iommu` names, no VirtIO-GPU (the GOP fallback
/// drives `/dev/dri/card0`), qemu-xhci keyboard + mouse fed over QMP.
const fn desktop_case(name: &'static str, iommu: &'static [&'static str]) -> SelfTest {
    SelfTest {
        qemu: iommu,
        feature: "desktop",
        disk_mib: LINUX_DISK_MIB,
        linux: true,
        hid_input: true,
        ..case(name, EXIT_FINISHED, DESKTOP_EXPECT)
    }
}

const REBOOT_EXPECT: &[&str] = &[
    "linux       personality agent",
    "lxtest-reboot: without the power capability: EPERM",
    "selftest: reboot refused without the power capability (EPERM); restarting from Ring 3",
    "lxtest-reboot: restarting the machine",
    "power       restarting (volume committed)",
];

const MESH_EXPECT: &[&str] = &[
    "virtio-net 52:54:00:4d:00:01 = 10.77.0.1: IOMMU domain",
    "virtio-net 52:54:00:4d:00:02 = 10.77.0.2: IOMMU domain",
    "serves net.status/net.policy/net.stream: 2 NIC(s), 5 telemetry blackhole rules",
    "selftest: mesh NIC 0 at",
    "selftest: mesh NIC 1 at",
    "selftest: mesh ML-KEM-768 + PSK handshake over the hub",
    "64 video frames",
    "zero-copy: read in NIC 1's receive slots, decrypted in place, keyed-BLAKE3 tags verified, sequence + TSC monotonic",
    "16 input frames B -> A",
    "selftest: mesh telemetry blackhole: telemetry payload (rule 4) and OTLP :4317 stream (rule 1) -> -EPERM before any DMA",
    "Wasm filter hook (ext.load) dropped :6100; 4 NetBlocked audited in streamer's chain",
    "selftest: mesh refusals: rogue net.stream/net.policy/net.status -13 (NetDenied audited)",
    "selftest: mesh mismatched pre-shared keys: HELLO refused",
    "selftest: mesh run 1: OK",
    "selftest: mesh run 2: OK",
    "selftest: mesh run 3: OK",
    "selftest: mesh third run left every count as the second: zero leaks",
    "selftest: mesh OK",
    BOOT_COMPLETE,
];

/// The streaming mesh under the IOMMU `qemu` adds, with two VirtIO-Net NICs
/// on one hub: ML-KEM sessions, zero-copy lanes, the telemetry blackhole.
const fn mesh_case(name: &'static str, qemu: &'static [&'static str]) -> SelfTest {
    SelfTest {
        name,
        feature: "mesh",
        memory: "512M",
        no_la57: false,
        smp: "4",
        qemu,
        exit: EXIT_FINISHED,
        expect: MESH_EXPECT,
        disk_mib: 0,
        linux: false,
        reboot_expect: &[],
        screenshot: false,
        lane_mib: 0,
        kv_mib: 0,
        usb: false,
        no_x2apic: false,
        hid_input: false,
        ramroot: false,
        decoy_stick: false,
        logs: false,
    }
}

const NETRAW_EXPECT: &[&str] = &[
    "virtio-net 52:54:00:12:34:56 = 10.77.0.1: IOMMU domain",
    "serves net.status/net.policy/net.stream: 1 NIC(s), 5 telemetry blackhole rules",
    "linux       mesh cap -> /dev/aetherion-net (Ring-3 stream + raw lanes), policy cap -> blackhole rules (block only)",
    "linux       inet provider cap -> /dev/aetherion-inet (AF_INET beyond 127.0.0.0/8)",
    "linux       kernel log cap -> /dev/kmsg + syslog (read-only, 128 KiB record log)",
    "records read from /dev/kmsg in order (xHCI, NVMe and NIC attach lines among them), EAGAIN at the end, writes EPERM; syslog READ_ALL",
    "nt-test: kmsg ro: /dev/kmsg EACCES, syslog EPERM without the kernel-log capability",
    "selftest: netraw run 4: /dev/kmsg + syslog read from Ring 3 (records 0..",
    "selftest: netraw NIC 0: virtio-net 52:54:00:12:34:56",
    "nt-test: net nic 0: virtio-net 52:54:00:12:34:56, link up, mtu 1500",
    "nt-test: net dhcp: lease 10.0.2.15 router 10.0.2.2 dns 10.0.2.3 from 10.0.2.2",
    "nt-test: net arp: 10.0.2.2 is at 52:55:0a:00:02:02",
    "nt-test: net dns: localhost -> 127.0.0.1 via 10.0.2.3",
    "nt-test: net tcp: 10.0.2.100:7 echoed 40 bytes, closed both ways",
    "nt-test: net blackhole: SYN to :4317 -> EPERM before DMA; user rule ",
    " blocked DNS -> EPERM, removed; built-in rule 1 stays (EPERM)",
    "nt-test: net OK",
    "nt-test: inet-remote: TCP echo with 10.0.2.100:7 from 10.0.2.15:",
    "DNS localhost -> 127.0.0.1 via 10.0.2.3:53, all through the provider",
    "nt-test: inet-remote ro: beyond loopback EACCES (mesh READ only), loopback works",
    "nt-test: provider: ",
    "on NIC 0's raw lane as 10.0.2.15; second registration EBUSY; own sockets loopback only",
    "selftest: netraw run 1: nt-test provider carried a child's TCP echo + DNS query from Ring 3, a reader refused; no registration, ring or socket left",
    "selftest: netraw run 4: nt-test provider carried a child's TCP echo + DNS query from Ring 3, a reader refused; no registration, ring or socket left",
    "nt-test: net ro: NIC_INFO answered; raw lane and POLICY_ADD refused (EACCES)",
    "PCI function(s) (virtio-net ",
    "eth0 52:54:00:12:34:56 up, nvme0n1 131072 sectors, 7 nodes refuse writes",
    "lxtest: sysinfo: read-only process: nvme0 model 'QEMU NVMe Ctrl' readable, serial refused (EACCES)",
    "lxtest: sysinfo OK",
    "selftest: netraw run 1: /proc/cpuinfo and /sys checked from Ring 3 (NVMe serial withheld from a reader)",
    "selftest: netraw run 4: /proc/cpuinfo and /sys checked from Ring 3 (NVMe serial withheld from a reader)",
    "selftest: netraw run 1: DHCP + ARP + DNS + TCP from Ring 3 on a raw lane",
    "selftest: netraw run 2: DHCP + ARP + DNS + TCP from Ring 3 on a raw lane",
    "selftest: netraw run 3: DHCP + ARP + DNS + TCP from Ring 3 on a raw lane",
    "selftest: netraw run 4: DHCP + ARP + DNS + TCP from Ring 3 on a raw lane",
    "selftest: netraw runs 3 and 4 each left every count as the run before: zero leaks",
    "selftest: netraw OK",
    BOOT_COMPLETE,
];

/// Raw lanes from Ring 3 under the IOMMU `qemu` adds: the Linux image and one
/// VirtIO-Net on QEMU's user network (DHCP, DNS, a `guestfwd` TCP echo at
/// 10.0.2.100:7, a `cat` per connection); a bare xHCI for `lxtest sysinfo`'s
/// PCI check.
const fn netraw_case(name: &'static str, qemu: &'static [&'static str]) -> SelfTest {
    SelfTest {
        qemu,
        feature: "netraw",
        disk_mib: LINUX_DISK_MIB,
        linux: true,
        ..case(name, EXIT_FINISHED, NETRAW_EXPECT)
    }
}

/// The Type-1 hypervisor under the IOMMU `qemu` adds, with an edu device to
/// pass through: hardware (SVM under TCG) and emulated vCPUs, rogue guests,
/// rogue DMA, a spinning guest, refusals.
const fn hv_case(name: &'static str, qemu: &'static [&'static str]) -> SelfTest {
    SelfTest {
        name,
        feature: "hv",
        memory: "512M",
        no_la57: false,
        smp: "4",
        qemu,
        exit: EXIT_FINISHED,
        expect: HV_EXPECT,
        disk_mib: 0,
        linux: false,
        reboot_expect: &[],
        screenshot: false,
        lane_mib: 0,
        kv_mib: 0,
        usb: false,
        no_x2apic: false,
        hid_input: false,
        ramroot: false,
        decoy_stick: false,
        logs: false,
    }
}

/// Wasm extensions in Ring 0 under the IOMMU `qemu` adds: a packet filter,
/// an infinite loop trapped on fuel, gated host calls, refused loads.
const fn ext_case(name: &'static str, qemu: &'static [&'static str]) -> SelfTest {
    SelfTest {
        name,
        feature: "ext",
        memory: "512M",
        no_la57: false,
        smp: "4",
        qemu,
        exit: EXIT_FINISHED,
        expect: EXT_EXPECT,
        disk_mib: 0,
        linux: false,
        reboot_expect: &[],
        screenshot: false,
        lane_mib: 0,
        kv_mib: 0,
        usb: false,
        no_x2apic: false,
        hid_input: false,
        ramroot: false,
        decoy_stick: false,
        logs: false,
    }
}

const SNAP_EXPECT: &[&str] = &[
    "serves snap.create/snap.restore/snap.fork/snap.drop",
    "selftest: snap checkpoint of pid",
    "one flipped bit -> snap.fork -74 (SnapTampered, section pages)",
    "selftest: snap restore in",
    "the process verified itself, so did pid",
    "selftest: snap run 1: OK",
    "selftest: snap run 2: OK",
    "selftest: snap run 3: OK",
    "checkpoints 0, file holds 0",
    "selftest: snap third run left every count as the second: zero leaks",
    "selftest: snap OK",
    BOOT_COMPLETE,
];

/// Live checkpoints: the Linux userland on NVMe behind the IOMMU `qemu`
/// adds; `lxtest snap` frozen, captured, mutated, rewound and forked.
const fn snap_case(name: &'static str, qemu: &'static [&'static str]) -> SelfTest {
    SelfTest {
        name,
        feature: "snap",
        memory: "512M",
        no_la57: false,
        smp: "4",
        qemu,
        exit: EXIT_FINISHED,
        expect: SNAP_EXPECT,
        disk_mib: LINUX_DISK_MIB,
        linux: true,
        reboot_expect: &[],
        screenshot: false,
        lane_mib: 0,
        kv_mib: 0,
        usb: false,
        no_x2apic: false,
        hid_input: false,
        ramroot: false,
        decoy_stick: false,
        logs: false,
    }
}

const ADAPT_EXPECT: &[&str] = &[
    "serves adapt.missing_symbol/install_shim/export_bundle/retire_shim",
    "nt-test: adapt ok (8 polls)",
    "selftest: adapt pid",
    "missed xinput1_4.dll!XInputGetStateEx: checkpointed + snapshot, provider told (names only)",
    "faulting Wasm shim trapped on trial -> process + /var/adapt rewound, shim retired",
    "correct shim passed (clean exit) and was promoted; save file = one clean pass",
    "selftest: adapt bundle",
    "custom section stripped",
    "forged byte rejected; rogue install/export -13",
    "selftest: adapt run 1: OK",
    "selftest: adapt run 2: OK",
    "selftest: adapt run 3: OK",
    "cases/checkpoints/shims/outbox 0, Win32 handles 0",
    "selftest: adapt third run left every count as the second: zero leaks",
    "selftest: adapt OK",
    BOOT_COMPLETE,
];

/// Native Win32 fast paths + soft-start: the Linux userland on NVMe behind
/// the IOMMU `qemu` adds; `nt-test adapt` misses a symbol, a faulting shim is
/// rewound, a good one promoted and exported.
const fn adapt_case(name: &'static str, qemu: &'static [&'static str]) -> SelfTest {
    SelfTest {
        name,
        feature: "adapt",
        memory: "512M",
        no_la57: false,
        smp: "4",
        qemu,
        exit: EXIT_FINISHED,
        expect: ADAPT_EXPECT,
        disk_mib: LINUX_DISK_MIB,
        linux: true,
        reboot_expect: &[],
        screenshot: false,
        lane_mib: 0,
        kv_mib: 0,
        usb: false,
        no_x2apic: false,
        hid_input: false,
        ramroot: false,
        decoy_stick: false,
        logs: false,
    }
}

/// The VirtIO-GPU the GPU cases add: modern PCI, DMA through the IOMMU.
const GPU_DEVICE: &str = "virtio-gpu-pci,iommu_platform=on,id=gpu0";

const GPU_EXPECT: &[&str] = &[
    "virtio-gpu: IOMMU domain",
    "bus mastering on, controlq MSI-X vector Some(",
    "GPU cap -> /dev/dri",
    "confined to IOMMU domain",
    "MSI-X completion interrupts",
    "blocked by the IOMMU",
    "page unchanged",
    "selftest: kernel KMS client:",
    "close released every mapping, resource and handle",
    "selftest: gpu linux refused",
    "drm: driver virtio_gpu",
    "drm: renderD128 MODE_GETRESOURCES -> EACCES",
    "mapped rw-s, pattern drawn",
    "lxtest-drm: ready",
    "drm: torn down",
    "selftest: gpu linux run 1: lxtest drm exit code 0",
    "selftest: gpu linux run 2: lxtest drm exit code 0",
    "selftest: gpu linux run 3: lxtest drm exit code 0",
    "selftest: gpu third Ring-3 run left every count as the second: zero leaks",
    "and re-attached (new domain",
    "selftest: gpu OK",
    BOOT_COMPLETE,
];

/// The Linux userland plus a VirtIO-GPU behind the IOMMU `qemu` adds; the
/// Ring-3 picture is screenshotted and checked.
const fn gpu_case(name: &'static str, qemu: &'static [&'static str]) -> SelfTest {
    SelfTest {
        name,
        feature: "gpu",
        memory: "512M",
        no_la57: false,
        smp: "4",
        qemu,
        exit: EXIT_FINISHED,
        expect: GPU_EXPECT,
        disk_mib: LINUX_DISK_MIB,
        linux: true,
        reboot_expect: &[],
        screenshot: true,
        lane_mib: 0,
        kv_mib: 0,
        usb: false,
        no_x2apic: false,
        hid_input: false,
        ramroot: false,
        decoy_stick: false,
        logs: false,
    }
}

const WIN_EXPECT: &[&str] = &[
    "nvme lane   ns2 16.0 MiB served raw to /dev/nvme-lane",
    "GPU cap -> /dev/dri, NT-sync cap -> /dev/ntsync, block-lane cap -> /dev/nvme-lane",
    "nt-test: ntsync stress: 8 threads x 2000 iterations",
    "counter 16000 exact, mutex free, semaphore drained",
    "auto-reset 4 sets -> 4 single wakes, abandoned mutex -> EOWNERDEAD",
    "nt-test: ntsync OK",
    "Windows-style syscalls -> SIGSYS (si_code 2, arch 0xc000003e",
    "and selector ALLOW pass through",
    "nt-test: gs/fs: 4 threads x own TEB",
    "nt-test: sud OK",
    "selftest: win sud:",
    "rt_sigreturn",
    "nt-test: nvme lane: 4 rounds x 1024 KiB written + read back zero-copy",
    "bad entries refused alone",
    "nt-test: gpu lane:",
    "64 tile flushes in 1 ENTER",
    "nt-test: lanes OK",
    "nt-test: lanes ro: WRITE refused (-EACCES) per entry, READ served",
    "selftest: win lanes: data areas IOMMU-mapped zero copy",
    "selftest: win revocation:",
    "selftest: win run 1: ntsync + sud + lanes exit code 0",
    "selftest: win run 3: ntsync + sud + lanes exit code 0",
    "selftest: win third run left every count as the second: zero leaks",
    "selftest: win OK",
    BOOT_COMPLETE,
];

/// Windows execution primitives: the Linux userland plus a raw NVMe lane
/// namespace and a VirtIO-GPU behind the IOMMU `qemu` adds.
const fn win_case(name: &'static str, qemu: &'static [&'static str]) -> SelfTest {
    SelfTest {
        name,
        feature: "win",
        memory: "512M",
        no_la57: false,
        smp: "4",
        qemu,
        exit: EXIT_FINISHED,
        expect: WIN_EXPECT,
        disk_mib: LINUX_DISK_MIB,
        linux: true,
        reboot_expect: &[],
        screenshot: false,
        lane_mib: 16,
        kv_mib: 0,
        usb: false,
        no_x2apic: false,
        hid_input: false,
        ramroot: false,
        decoy_stick: false,
        logs: false,
    }
}

const KV_EXPECT: &[&str] = &[
    "kv cold     ns3 16.0 MiB reserved as the KV-cache cold tier",
    "kv          KV-cache pool: VRAM window 24 MiB (GPU IOMMU domain), DDR 64 MiB (2 MiB under a game), NVMe ns3 16 MiB",
    "accel       unified EDF deadline scheduler: Npu soft-npu, Cpu cpu-int8",
    "selftest: kv pool: agent llm",
    "selftest: kv accel:",
    "game: master,",
    "game: torn down",
    "kv governor foreground",
    "selftest: kv game:",
    "selftest: kv gaming cores:",
    "background slices on reserved cores 0",
    "selftest: kv restore: 6 allocation(s) back in VRAM, every page BLAKE3-verified, patterns + NPU results identical",
    "selftest: kv intents:",
    "kv.restore of a corrupted NVMe copy -> -74",
    "selftest: kv run 1:",
    "selftest: kv run 3:",
    "selftest: kv third run left every count as the second: zero leaks",
    "selftest: kv OK",
    BOOT_COMPLETE,
];

/// AI memory + scheduling: the Linux userland (for `lxtest game`), a lane
/// namespace and a 16 MiB KV cold-tier namespace, VirtIO-GPU, behind the
/// IOMMU `qemu` adds.
const fn kv_case(name: &'static str, qemu: &'static [&'static str]) -> SelfTest {
    SelfTest {
        name,
        feature: "kv",
        memory: "512M",
        no_la57: false,
        smp: "4,sockets=1,cores=4,threads=1",
        qemu,
        exit: EXIT_FINISHED,
        expect: KV_EXPECT,
        disk_mib: LINUX_DISK_MIB,
        linux: true,
        reboot_expect: &[],
        screenshot: false,
        lane_mib: 16,
        kv_mib: 16,
        usb: false,
        no_x2apic: false,
        hid_input: false,
        ramroot: false,
        decoy_stick: false,
        logs: false,
    }
}

/// NVMe behind the IOMMU `qemu` adds, on a 64 MiB disk image, booted twice.
const fn nvme_case(name: &'static str, qemu: &'static [&'static str]) -> SelfTest {
    SelfTest {
        name,
        feature: "nvme",
        memory: "512M",
        no_la57: false,
        smp: "4",
        qemu,
        exit: EXIT_FINISHED,
        expect: NVME_EXPECT,
        disk_mib: 64,
        linux: false,
        reboot_expect: NVME_REBOOT_EXPECT,
        screenshot: false,
        lane_mib: 0,
        kv_mib: 0,
        usb: false,
        no_x2apic: false,
        hid_input: false,
        ramroot: false,
        decoy_stick: false,
        logs: false,
    }
}

/// The foreign NVMe drive of the `usb` case (a pattern, no AetherionFS).
const FOREIGN_NVME_MIB: u64 = 16;

/// Booted from the raw USB image on an xHCI stick, under AMD-Vi: the
/// bare-metal bring-up path (RTC wall clock, HPET reference, inventory),
/// the boot disk by GUID beside a decoy stick, and the `SOVLOGS` record
/// files written from Ring 3 (boot `$n`).
macro_rules! usb_expect {
    ($n:literal, $found:literal, $counted:literal) => {
        &[
            "selftest: rtc ",
            "selftest: wall clock follows the CMOS RTC",
            "selftest: HPET",
            "selftest: xHCI USB controller 1b36:000d",
            "  usb         disk ",
            " [not the boot disk]",
            " [boot disk]",
            "boot disk: ",
            "only its SOVLOGS record files and SOVDATA partition are ever written, 1 other USB disk(s) never written",
            "  usb         logs SOVLOGS (partition #2, FAT32, 512 B clusters): 8 record file(s), 2.0 MiB writable in place (4096 blocks); GPT, ESP, FAT metadata and other disks never written",
            "RECORD00.LOG 256.0 KiB in 1 extent(s) from LBA ",
            "  usb         data SOVDATA (partition #3, 32.0 MiB): LBA ",
            "writable (65536 blocks); GPT, ESP and other partitions never written",
            "ns1 holds no AetherionFS volume (not formatting): not an Aetherion disk, left untouched (never written)",
            "rootfs.img in RAM (volatile, ",
            ", logs cap -> /dev/aetherion-logs",
            "  data        SOVDATA partition #3 (32.0 MiB) holds an encrypted AetherionFS volume (Argon2id 8 MiB, t = 2, p = 1): locked until /dev/aetherion-data unlocks it",
            "selftest: boot disk found by GPT GUIDs",
            "selftest: SOVLOGS write window = 8 record files, 4096 blocks in ",
            "12 writes to the GPT, ESP, FATs and root directory refused before any command",
            concat!("lxtest-logs: boot ", $n, ": 8 record files; RECORD00.LOG header \"aetherion-log v1 boot ", $n, "\" + 600 bytes at 4000 written in place and read back", $found, "; ENOSPC past the end, short write at the end, ftruncate/O_TRUNC EPERM, create EROFS"),
            concat!("lxtest-logs: reader: RECORD00.LOG reads boot ", $n, "; a write open is EACCES"),
            concat!("selftest: SOVLOGS RECORD00.LOG reads back \"aetherion-log v1 boot ", $n, "\" through the driver; "),
            "all inside the window; 13 writes outside it refused",
            "selftest: SOVDATA write window = partition #3, LBA ",
            "(65536 blocks of 512 B); 8 writes beside it and to the GPT, ESP and SOVLOGS refused before any command",
            "): /data unlock refused (errno 129)",
            "  data        aetherionfs unlocked /data (SOVDATA partition #3): generation ",
            "): /data unlocked",
            "lxtest-unlock: /data absent while locked; a forked child EACCES; a wrong passphrase EKEYREJECTED (1 failure(s)), EAGAIN during the 1 s wait; unlocked after it, then EALREADY; /data/README reads back",
            "selftest: /data tamper: a flipped ciphertext bit in /README's extent (block ",
            "reads Corrupt; restored, it reads back",
            concat!("lxtest-data: boot ", $n, ": /data/boots counts ", $n, " on its own volume (st_dev 0x802, / 0x801)", $counted, ", ", $n, " history file(s); rename across the mount EXDEV both ways, an absolute link and /data/.. lead to the root"),
            concat!("lxtest-data: reader: /data/boots reads ", $n, "; a write open and a create are EACCES"),
            concat!("selftest: /data/boots reads ", $n, " through the volume; "),
            "selftest: usb OK",
            "== hardware inventory",
            "  time        ",
            "  cores       ",
            "  iommu       AMD-Vi default-deny on 1 unit(s)",
            "  boot        USB ",
            "; /data SOVDATA #3 32.0 MiB (encrypted)",
            " found by GUID; writes: SOVLOGS #2 records + SOVDATA #3 only; 1 other USB disk(s) never written",
            "  tpm         no TPM 2.0 table",
            "  virt        AMD-V (SVM)",
            "    USB   ",
            " 0c:03 1b36:000d Red Hat (QEMU) xHCI",
            BOOT_COMPLETE,
        ]
    };
}
const USB_EXPECT: &[&str] = usb_expect!("1", "", "");
const USB_REBOOT_EXPECT: &[&str] = usb_expect!("2", ", boot 1's record found", ", boot 1's count found");

const SELFTESTS: &[SelfTest] = &[
    SelfTest {
        qemu: &["-device", "amd-iommu,dma-remap=on,intremap=on"],
        memory: "1G",
        usb: true,
        decoy_stick: true,
        logs: true,
        disk_mib: FOREIGN_NVME_MIB,
        reboot_expect: USB_REBOOT_EXPECT,
        ..case("usb", EXIT_FINISHED, USB_EXPECT)
    },
    case(
        "bp",
        EXIT_FINISHED,
        &["[trap] #BP Breakpoint at rip", "selftest: #BP resumed with all registers preserved", BOOT_COMPLETE],
    ),
    case("de", EXIT_TRAP_DUMPED, &["*** CPU EXCEPTION: #DE Divide Error (vector 0) ***"]),
    case(
        "ud",
        EXIT_TRAP_DUMPED,
        &[
            "*** CPU EXCEPTION: #UD Invalid Opcode (vector 6) ***",
            "error  (none)",
            "rax 0x5ca1ab1e00000000",
            "rcx 0x5ca1ab1e00000001",
            "rdx 0x5ca1ab1e00000002",
            "rbx 0x5ca1ab1e00000003",
            "rbp 0x5ca1ab1e00000005",
            "rsi 0x5ca1ab1e00000006",
            "rdi 0x5ca1ab1e00000007",
            " r8 0x5ca1ab1e00000008",
            "r11 0x5ca1ab1e0000000b",
            "r15 0x5ca1ab1e0000000f",
            "cs  0x0008",
            "ss  0x0010",
        ],
    ),
    case("gp", EXIT_TRAP_DUMPED, &["*** CPU EXCEPTION: #GP General Protection (vector 13) ***", "[no selector]"]),
    case(
        "pf",
        EXIT_TRAP_DUMPED,
        &[
            "*** CPU EXCEPTION: #PF Page Fault (vector 14) ***",
            "[read, not-present, supervisor]",
            "cr2 lies in the boot stack guard page",
        ],
    ),
    case(
        "stack-overflow",
        EXIT_TRAP_DUMPED,
        &["*** CPU EXCEPTION: #DF Double Fault (vector 8) ***", "cr2 lies in the boot stack guard page"],
    ),
    SelfTest {
        name: "paging",
        feature: "paging",
        memory: "4G",
        no_la57: false,
        smp: "4",
        qemu: &[],
        exit: EXIT_FINISHED,
        expect: PAGING_EXPECT,
        disk_mib: 0,
        linux: false,
        reboot_expect: &[],
        screenshot: false,
        lane_mib: 0,
        kv_mib: 0,
        usb: false,
        no_x2apic: false,
        hid_input: false,
        ramroot: false,
        decoy_stick: false,
        logs: false,
    },
    SelfTest {
        name: "paging-4level",
        feature: "paging",
        memory: "4G",
        no_la57: true,
        smp: "4",
        qemu: &[],
        exit: EXIT_FINISHED,
        expect: PAGING_EXPECT,
        disk_mib: 0,
        linux: false,
        reboot_expect: &[],
        screenshot: false,
        lane_mib: 0,
        kv_mib: 0,
        usb: false,
        no_x2apic: false,
        hid_input: false,
        ramroot: false,
        decoy_stick: false,
        logs: false,
    },
    case(
        "wx-rodata",
        EXIT_TRAP_DUMPED,
        &["*** CPU EXCEPTION: #PF Page Fault (vector 14) ***", "[write, protection, supervisor]"],
    ),
    case(
        "wx-stack-exec",
        EXIT_TRAP_DUMPED,
        &["*** CPU EXCEPTION: #PF Page Fault (vector 14) ***", "[fetch, protection, supervisor]"],
    ),
    case(
        "vm-unmap-fault",
        EXIT_TRAP_DUMPED,
        &["*** CPU EXCEPTION: #PF Page Fault (vector 14) ***", "[read, not-present, supervisor]"],
    ),
    case(
        "heap",
        EXIT_FINISHED,
        &[
            "rw- NX, values verified",
            "3000 mixed boxes (1..700 B) churned, no corruption",
            "Box<align 4096>",
            "all frames returned",
            "selftest: heap OK",
            BOOT_COMPLETE,
        ],
    ),
    case("agents", EXIT_FINISHED, AGENTS_EXPECT),
    SelfTest {
        name: "agents-4level",
        feature: "agents",
        memory: "512M",
        no_la57: true,
        smp: "4",
        qemu: &[],
        exit: EXIT_FINISHED,
        expect: AGENTS_EXPECT,
        disk_mib: 0,
        linux: false,
        reboot_expect: &[],
        screenshot: false,
        lane_mib: 0,
        kv_mib: 0,
        usb: false,
        no_x2apic: false,
        hid_input: false,
        ramroot: false,
        decoy_stick: false,
        logs: false,
    },
    case(
        "thread-stack-overflow",
        EXIT_TRAP_DUMPED,
        &["*** CPU EXCEPTION: #DF Double Fault (vector 8) ***", "cr2 lies in the kernel thread stack guard page"],
    ),
    SelfTest {
        name: "smp",
        feature: "smp",
        memory: "512M",
        no_la57: false,
        smp: "4,sockets=1,cores=2,threads=2",
        qemu: &["-device", "edu"],
        exit: EXIT_FINISHED,
        expect: SMP_EXPECT,
        disk_mib: 0,
        linux: false,
        reboot_expect: &[],
        screenshot: false,
        lane_mib: 0,
        kv_mib: 0,
        usb: false,
        no_x2apic: false,
        hid_input: false,
        ramroot: false,
        decoy_stick: false,
        logs: false,
    },
    SelfTest {
        name: "smp-4level",
        feature: "smp",
        memory: "512M",
        no_la57: true,
        smp: "4,sockets=1,cores=2,threads=2",
        qemu: &["-device", "edu"],
        exit: EXIT_FINISHED,
        expect: SMP_EXPECT,
        disk_mib: 0,
        linux: false,
        reboot_expect: &[],
        screenshot: false,
        lane_mib: 0,
        kv_mib: 0,
        usb: false,
        no_x2apic: false,
        hid_input: false,
        ramroot: false,
        decoy_stick: false,
        logs: false,
    },
    SelfTest {
        name: "smp-topology",
        feature: "smp",
        memory: "512M",
        no_la57: false,
        smp: "8,sockets=2,cores=2,threads=2",
        qemu: &[],
        exit: EXIT_FINISHED,
        expect: &[
            "8/8 CPUs online",
            "2 package(s), 4 core(s), 2 thread(s)/core",
            "L3 2 domain(s)",
            "TLB shootdown: 7 AP(s)",
            "IRQ-safe spinlock: 8 CPUs",
            "selftest: smp OK",
        ],
        disk_mib: 0,
        linux: false,
        reboot_expect: &[],
        screenshot: false,
        lane_mib: 0,
        kv_mib: 0,
        usb: false,
        no_x2apic: false,
        hid_input: false,
        ramroot: false,
        decoy_stick: false,
        logs: false,
    },
    SelfTest {
        name: "xapic",
        feature: "smp",
        memory: "512M",
        no_la57: false,
        smp: "4,sockets=1,cores=2,threads=2",
        qemu: &[],
        exit: EXIT_FINISHED,
        expect: XAPIC_EXPECT,
        disk_mib: 0,
        linux: false,
        reboot_expect: &[],
        screenshot: false,
        lane_mib: 0,
        kv_mib: 0,
        usb: false,
        no_x2apic: true,
        hid_input: false,
        ramroot: false,
        decoy_stick: false,
        logs: false,
    },
    SelfTest {
        name: "iommu",
        feature: "iommu",
        memory: "512M",
        no_la57: false,
        smp: "4",
        qemu: &["-device", "intel-iommu", "-device", "edu"],
        exit: EXIT_FINISHED,
        expect: IOMMU_EXPECT,
        disk_mib: 0,
        linux: false,
        reboot_expect: &[],
        screenshot: false,
        lane_mib: 0,
        kv_mib: 0,
        usb: false,
        no_x2apic: false,
        hid_input: false,
        ramroot: false,
        decoy_stick: false,
        logs: false,
    },
    SelfTest {
        name: "iommu-amd",
        feature: "iommu",
        memory: "512M",
        no_la57: false,
        smp: "4",
        qemu: &["-device", "amd-iommu,dma-remap=on,intremap=on", "-device", "edu"],
        exit: EXIT_FINISHED,
        expect: IOMMU_EXPECT,
        disk_mib: 0,
        linux: false,
        reboot_expect: &[],
        screenshot: false,
        lane_mib: 0,
        kv_mib: 0,
        usb: false,
        no_x2apic: false,
        hid_input: false,
        ramroot: false,
        decoy_stick: false,
        logs: false,
    },
    // AMD-Vi interrupt remapping (the target board's mode: legacy 32-bit
    // entries, no XTSup): edu with a 64-bit DMA mask, so it can write into
    // the MSI window.
    SelfTest {
        name: "irq-remap-amd",
        feature: "irq-remap",
        memory: "512M",
        no_la57: false,
        smp: "4",
        qemu: &["-device", "amd-iommu,dma-remap=on,intremap=on", "-device", "edu,dma_mask=0xffffffffffffffff"],
        exit: EXIT_FINISHED,
        expect: IRQ_REMAP_EXPECT,
        disk_mib: 0,
        linux: false,
        reboot_expect: &[],
        screenshot: false,
        lane_mib: 0,
        kv_mib: 0,
        usb: false,
        no_x2apic: false,
        hid_input: false,
        ramroot: false,
        decoy_stick: false,
        logs: false,
    },
    nvme_case("nvme", &["-device", "intel-iommu"]),
    nvme_case("nvme-amd", &["-device", "amd-iommu,dma-remap=on,intremap=on"]),
    smp_case("ring", "ring", false, RING_EXPECT),
    smp_case("bus", "bus", false, BUS_EXPECT),
    smp_case("user", "user", false, USER_EXPECT),
    smp_case("user-4level", "user", true, USER_EXPECT),
    linux_case("linux", &["-device", "intel-iommu"], false),
    linux_case("linux-amd", &["-device", "amd-iommu,dma-remap=on,intremap=on"], false),
    linux_case("linux-4level", &["-device", "intel-iommu"], true),
    compat_case("compat", &["-device", "intel-iommu"]),
    compat_case("compat-amd", &["-device", "amd-iommu,dma-remap=on,intremap=on"]),
    ramroot_case("ramroot", &["-device", "intel-iommu"], true),
    ramroot_case("ramroot-amd", &["-device", "amd-iommu,dma-remap=on,intremap=on"], false),
    gpu_case("gpu", &["-device", "intel-iommu", "-device", GPU_DEVICE]),
    gpu_case("gpu-amd", &["-device", "amd-iommu,dma-remap=on,intremap=on", "-device", GPU_DEVICE]),
    win_case("win", &["-device", "intel-iommu", "-device", GPU_DEVICE]),
    win_case("win-amd", &["-device", "amd-iommu,dma-remap=on,intremap=on", "-device", GPU_DEVICE]),
    kv_case("kv", &["-device", "intel-iommu", "-device", GPU_DEVICE]),
    kv_case("kv-amd", &["-device", "amd-iommu,dma-remap=on,intremap=on", "-device", GPU_DEVICE]),
    attest_case("attest", &["-device", "intel-iommu"]),
    attest_case("attest-amd", &["-device", "amd-iommu,dma-remap=on,intremap=on"]),
    ext_case("ext", &["-device", "intel-iommu"]),
    ext_case("ext-amd", &["-device", "amd-iommu,dma-remap=on,intremap=on"]),
    snap_case("snap", &["-device", "intel-iommu"]),
    snap_case("snap-amd", &["-device", "amd-iommu,dma-remap=on,intremap=on"]),
    adapt_case("adapt", &["-device", "intel-iommu"]),
    adapt_case("adapt-amd", &["-device", "amd-iommu,dma-remap=on,intremap=on"]),
    hv_case("hv", &["-device", "intel-iommu", "-device", "edu"]),
    hv_case("hv-amd", &["-device", "amd-iommu,dma-remap=on,intremap=on", "-device", "edu"]),
    mesh_case(
        "mesh",
        &[
            "-device",
            "intel-iommu",
            "-netdev",
            "hubport,id=n0,hubid=0",
            "-device",
            "virtio-net-pci,netdev=n0,mac=52:54:00:4d:00:01,iommu_platform=on,disable-legacy=on",
            "-netdev",
            "hubport,id=n1,hubid=0",
            "-device",
            "virtio-net-pci,netdev=n1,mac=52:54:00:4d:00:02,iommu_platform=on,disable-legacy=on",
        ],
    ),
    xhci_case("xhci", &["-device", "intel-iommu"]),
    xhci_case("xhci-amd", &["-device", "amd-iommu,dma-remap=on,intremap=on"]),
    hub_case("hub", &["-device", "intel-iommu"]),
    hub_case("hub-amd", &["-device", "amd-iommu,dma-remap=on,intremap=on"]),
    desktop_case("desktop", &["-device", "intel-iommu"]),
    desktop_case("desktop-amd", &["-device", "amd-iommu,dma-remap=on,intremap=on"]),
    // `reboot(2)` resets the VM; QEMU runs with -no-reboot, so it exits 0.
    SelfTest {
        qemu: &["-device", "intel-iommu"],
        disk_mib: LINUX_DISK_MIB,
        linux: true,
        ..case("reboot", 0, REBOOT_EXPECT)
    },
    netraw_case(
        "netraw",
        &[
            "-device",
            "intel-iommu",
            "-netdev",
            "user,id=n0,guestfwd=tcp:10.0.2.100:7-cmd:cat",
            "-device",
            "virtio-net-pci,netdev=n0,mac=52:54:00:12:34:56,iommu_platform=on,disable-legacy=on",
            "-device",
            "qemu-xhci",
        ],
    ),
    netraw_case(
        "netraw-amd",
        &[
            "-device",
            "amd-iommu,dma-remap=on,intremap=on",
            "-netdev",
            "user,id=n0,guestfwd=tcp:10.0.2.100:7-cmd:cat",
            "-device",
            "virtio-net-pci,netdev=n0,mac=52:54:00:12:34:56,iommu_platform=on,disable-legacy=on",
            "-device",
            "qemu-xhci",
        ],
    ),
    mesh_case(
        "mesh-amd",
        &[
            "-device",
            "amd-iommu,dma-remap=on,intremap=on",
            "-netdev",
            "hubport,id=n0,hubid=0",
            "-device",
            "virtio-net-pci,netdev=n0,mac=52:54:00:4d:00:01,iommu_platform=on,disable-legacy=on",
            "-netdev",
            "hubport,id=n1,hubid=0",
            "-device",
            "virtio-net-pci,netdev=n1,mac=52:54:00:4d:00:02,iommu_platform=on,disable-legacy=on",
        ],
    ),
];

/// QEMU arguments attaching `img` as an NVMe controller's namespace 1 (and
/// `lane`, if any, as its raw namespace 2 for bypass lanes, and `kv`, if
/// any, as its raw namespace 3, the KV-cache cold tier).
fn nvme_args(img: &Path, lane: Option<&Path>, kv: Option<&Path>) -> Vec<OsString> {
    let drive = |p: &Path, id: &str| format!("file={},if=none,id={id},format=raw", p.display());
    let mut args: Vec<String> = match lane {
        None => vec!["-drive".into(), drive(img, "nvm"), "-device".into(), "nvme,serial=aetherion0,drive=nvm".into()],
        Some(lane) => vec![
            "-drive".into(),
            drive(img, "nvm"),
            "-drive".into(),
            drive(lane, "nvmlane"),
            "-device".into(),
            "nvme,serial=aetherion0,id=nvme0".into(),
            "-device".into(),
            "nvme-ns,drive=nvm,bus=nvme0,nsid=1".into(),
            "-device".into(),
            "nvme-ns,drive=nvmlane,bus=nvme0,nsid=2".into(),
        ],
    };
    if let (Some(_), Some(kv)) = (lane, kv) {
        args.extend([
            "-drive".into(),
            drive(kv, "nvmkv"),
            "-device".into(),
            "nvme-ns,drive=nvmkv,bus=nvme0,nsid=3".into(),
        ]);
    }
    args.into_iter().map(OsString::from).collect()
}

/// System calls v4.2.0 implemented (`mincore`, `utimensat`, `recvmmsg`,
/// `sendmmsg`, `membarrier`, `preadv2`, `pwritev2`, `close_range`,
/// `epoll_pwait2`): a Linux self-test log never says one is missing (ld-musl
/// calls `membarrier` at start-up, musl's `pwrite` is `pwritev2`).
const IMPLEMENTED_SINCE_4_2: [u32; 9] = [27, 280, 299, 307, 324, 327, 328, 436, 441];

/// Never acceptable in any self-test log.
const FORBIDDEN: &[&str] =
    &["nested CPU exception", "DOUBLE PANIC", "seraph-frame: unhandled", "handler returned from"];
/// The kernel's `BANNER`, matched verbatim. Version-free: the version has
/// its own line ([`version_line`]).
const BANNER: &str = "Aetherion Framekernel: Ring 0 Online";
/// What the kernel prints when it finished booting (and any self-test) and
/// halts: the kernel's `BOOT_COMPLETE`, matched verbatim. Version- and
/// phase-free, so it never needs to change with a release.
const BOOT_COMPLETE: &str = "Aetherion Framekernel: Boot complete";

/// The start of the kernel's version line: the workspace version this xtask
/// was built with (the kernel's is the same), then the commit.
fn version_line() -> String {
    format!("  aetherion   v{} (", env!("CARGO_PKG_VERSION"))
}

/// The commit being built, for the kernel's version line: `AETHERION_COMMIT`
/// when set (`repro` builds copies outside the repository), else the short
/// hash, `-dirty` with uncommitted changes to tracked files; `unknown`
/// without git.
fn git_commit() -> String {
    if let Some(c) = std::env::var_os("AETHERION_COMMIT").filter(|c| !c.is_empty()) {
        return c.to_string_lossy().into_owned();
    }
    let git = |args: &[&str]| {
        Command::new("git")
            .current_dir(root())
            .args(args)
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
    };
    match git(&["rev-parse", "--short=12", "HEAD"]) {
        Some(hash) if !hash.is_empty() => {
            let dirty = git(&["status", "--porcelain", "--untracked-files=no"]).is_some_and(|s| !s.is_empty());
            if dirty { format!("{hash}-dirty") } else { hash }
        }
        _ => "unknown".into(),
    }
}
const SELFTEST_TIMEOUT: Duration = Duration::from_secs(90);

/// A case's time limit: the compat cases touch and scrub some 10 GiB of guest
/// RAM (PUI-43: 2.5 GiB three times, then a child exhausting 4 GiB).
fn selftest_timeout(case: &SelfTest) -> Duration {
    if case.feature == "compat" { Duration::from_secs(240) } else { SELFTEST_TIMEOUT }
}

fn selftest_names() -> String {
    SELFTESTS.iter().map(|c| c.name).collect::<Vec<_>>().join(" ")
}

/// Paging depth the case must report, if it pins one.
fn expected_levels(case: &SelfTest, la57_available: bool) -> Option<&'static str> {
    if case.feature != "paging" && !case.no_la57 {
        None
    } else if case.no_la57 || !la57_available {
        Some("4-level")
    } else {
        Some("5-level")
    }
}

fn strip_ansi(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\x1b' => {
                if chars.peek() == Some(&'[') {
                    chars.next();
                    for c in chars.by_ref() {
                        if ('@'..='~').contains(&c) {
                            break;
                        }
                    }
                }
            }
            '\r' => {}
            c => out.push(c),
        }
    }
    out
}

/// Run QEMU to completion (or timeout), returning (exit code, serial log).
fn run_captured(cmd: Command, timeout: Duration) -> Result<(Option<i32>, String)> {
    run_watched(cmd, timeout, None, None).map(|(code, log, _)| (code, log))
}

/// Where to put a screenshot: (QMP socket, PPM file).
type Shot<'a> = (&'a Path, &'a Path);
/// Whether the screenshot was taken.
type ShotResult = std::result::Result<(), String>;

/// [`run_captured`]; with `shot`, take the screenshot as soon as the guest
/// prints its ready line (the result: `None` if it never did); with
/// `input` (a QMP socket), inject keyboard and mouse input each time the
/// guest prints [`screen::HID_READY`], and Ctrl+C then Ctrl+D each time it
/// prints [`screen::CTRL_READY`], and Left Meta + Left Shift + a key past
/// F12 each time it prints [`screen::FKEY_READY`]; remove the hub's
/// keyboard on each [`screen::UNPLUG_READY`] and add it back on each
/// [`screen::REPLUG_READY`].
fn run_watched(
    mut cmd: Command,
    timeout: Duration,
    shot: Option<Shot<'_>>,
    input: Option<&Path>,
) -> Result<(Option<i32>, String, Option<ShotResult>)> {
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("failed to spawn QEMU: {e}"))?;
    let mut stdout = child.stdout.take().expect("piped");
    let shot = shot.map(|(s, o)| (s.to_path_buf(), o.to_path_buf()));
    let input = input.map(Path::to_path_buf);
    let reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let mut taken = None;
        let (mut injected, mut ctrl_injected, mut fkeys_injected, mut cursor_injected) = (0, 0, 0, 0);
        let (mut unplugged, mut replugged) = (0, 0);
        let mut chunk = [0u8; 4096];
        loop {
            match stdout.read(&mut chunk) {
                Ok(0) | Err(_) => break,
                Ok(n) => buf.extend_from_slice(&chunk[..n]),
            }
            if let Some(sock) = &input {
                let text = String::from_utf8_lossy(&buf);
                let ready = text.split(screen::HID_READY).skip(1).filter(|rest| rest.contains('\n')).count();
                while injected < ready {
                    injected += 1;
                    if let Err(e) = screen::inject_input(sock) {
                        eprintln!("xtask: QMP input injection {injected} failed: {e}");
                    }
                }
                let ctrl = text.split(screen::CTRL_READY).skip(1).filter(|rest| rest.contains('\n')).count();
                while ctrl_injected < ctrl {
                    ctrl_injected += 1;
                    if let Err(e) = screen::inject_ctrl(sock) {
                        eprintln!("xtask: QMP Ctrl+C / Ctrl+D injection {ctrl_injected} failed: {e}");
                    }
                }
                let fkeys = text.split(screen::FKEY_READY).skip(1).filter(|rest| rest.contains('\n')).count();
                while fkeys_injected < fkeys {
                    fkeys_injected += 1;
                    if let Err(e) = screen::inject_fkeys(sock) {
                        eprintln!("xtask: QMP Meta+Shift+F23 injection {fkeys_injected} failed: {e}");
                    }
                }
                let cursor = text.split(screen::CURSOR_READY).skip(1).filter(|rest| rest.contains('\n')).count();
                while cursor_injected < cursor {
                    cursor_injected += 1;
                    if let Err(e) = screen::inject_cursor(sock) {
                        eprintln!("xtask: QMP cursor-key injection {cursor_injected} failed: {e}");
                    }
                }
                let unplug = text.split(screen::UNPLUG_READY).skip(1).filter(|rest| rest.contains('\n')).count();
                while unplugged < unplug {
                    unplugged += 1;
                    if let Err(e) = screen::unplug(sock, screen::HUB_KEYBOARD.0) {
                        eprintln!("xtask: QMP device_del {unplugged} failed: {e}");
                    }
                }
                let replug = text.split(screen::REPLUG_READY).skip(1).filter(|rest| rest.contains('\n')).count();
                while replugged < replug {
                    replugged += 1;
                    if let Err(e) = screen::replug(sock, screen::HUB_KEYBOARD) {
                        eprintln!("xtask: QMP device_add {replugged} failed: {e}");
                    }
                }
            }
            if let Some((sock, out)) = &shot
                && taken.is_none()
            {
                let text = String::from_utf8_lossy(&buf);
                if text.split(screen::READY).nth(1).is_some_and(|rest| rest.contains('\n')) {
                    taken = Some(screen::screendump(sock, "gpu0", out));
                }
            }
        }
        (buf, taken)
    });
    let deadline = Instant::now() + timeout;
    let code = loop {
        if let Some(st) = child.try_wait().map_err(|e| e.to_string())? {
            break st.code();
        }
        if Instant::now() > deadline {
            let _ = child.kill();
            let _ = child.wait();
            break None;
        }
        std::thread::sleep(Duration::from_millis(100));
    };
    let (log, taken) = reader.join().unwrap_or_default();
    Ok((code, String::from_utf8_lossy(&log).into_owned(), taken))
}

/// Whether the guest CPU model offers LA57: TCG's `max` always does; KVM's
/// `host` only if the host CPU does (WSL2's does not).
fn guest_la57(opts: &Opts) -> bool {
    if opts.no_kvm || !kvm_usable() {
        return true;
    }
    fs::read_to_string("/proc/cpuinfo")
        .is_ok_and(|c| c.lines().filter(|l| l.starts_with("flags")).any(|l| l.split_whitespace().any(|w| w == "la57")))
}

fn check_selftest(case: &SelfTest, code: Option<i32>, log: &str, la57: bool) -> Vec<String> {
    let mut problems = Vec::new();
    match code {
        Some(c) if c == case.exit => {}
        Some(c) => problems.push(format!(
            "exit {c} ({}), expected {} ({})",
            describe_exit(c),
            case.exit,
            describe_exit(case.exit)
        )),
        None => problems.push("timed out (hang, or QEMU killed)".into()),
    }
    if let Some(levels) = expected_levels(case, la57)
        && !log.contains(&format!("paging      {levels}"))
    {
        problems.push(format!("expected {levels} paging"));
    }
    for want in std::iter::once(&BANNER).chain(case.expect) {
        if !log.contains(want) {
            problems.push(format!("missing {want:?}"));
        }
    }
    if !log.contains(&version_line()) {
        problems.push(format!("missing the version line {:?}", version_line()));
    }
    for bad in FORBIDDEN {
        if log.contains(bad) {
            problems.push(format!("log contains {bad:?}"));
        }
    }
    if case.linux {
        for n in IMPLEMENTED_SINCE_4_2 {
            let line = format!("system call {n} not implemented");
            if log.contains(&line) {
                problems.push(format!("log contains {line:?}"));
            }
        }
    }
    if case.exit != EXIT_PANICKED && log.contains("KERNEL PANIC") {
        problems.push("unexpected kernel panic".into());
    }
    if case.usb
        && let Err(e) = check_rtc_date(log)
    {
        problems.push(e);
    }
    if case.feature == "desktop"
        && let Err(e) = check_winsize(log)
    {
        problems.push(e);
    }
    // #PF must report exactly the address the test touched.
    if let Some(rest) = log.split("selftest: expected fault address ").nth(1) {
        let addr = rest.split_whitespace().next().unwrap_or("");
        if !log.contains(&format!("cr2    {addr}")) {
            problems.push(format!("cr2 does not equal the expected fault address {addr}"));
        }
    }
    problems
}

/// `(year, month, day)` of day `z` since 1970-01-01 (proleptic Gregorian).
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}

/// `YYYY-MM-DD` of `secs` since the Unix epoch (UTC).
fn utc_date(secs: u64) -> String {
    let (y, m, d) = civil_from_days((secs / 86_400) as i64);
    format!("{y:04}-{m:02}-{d:02}")
}

/// QEMU's CMOS clock starts at the host's UTC time: the kernel's `rtc` boot
/// line must show today's date (or yesterday's, across midnight).
fn check_rtc_date(log: &str) -> std::result::Result<(), String> {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_err(|e| e.to_string())?.as_secs();
    let ok = [utc_date(now), utc_date(now.saturating_sub(86_400))];
    let line = log.lines().find(|l| l.starts_with("  rtc ")).ok_or("no `rtc` boot line")?;
    if ok.iter().any(|d| line.contains(d.as_str())) {
        Ok(())
    } else {
        Err(format!("RTC line {:?} does not show the host's UTC date {}", line.trim(), ok[0]))
    }
}

/// Lower-case hex of `bytes`.
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Both boots of a `ramroot` case must report the module's BLAKE3 as the
/// root image file hashes on the host (the kernel hashes the module after
/// its writes and a commit).
fn check_ramroot(img: &Path, logs: &[&str]) -> std::result::Result<String, String> {
    let bytes = fs::read(img).map_err(|e| format!("{}: {e}", img.display()))?;
    let want =
        format!("BLAKE3 {} unchanged after writes and a commit", hex(cherub_fs::blake3::hash(&bytes).as_bytes()));
    for (i, log) in logs.iter().enumerate() {
        if !log.contains(&want) {
            return Err(format!("boot {}: the module digest is not the image file's ({want:?})", i + 1));
        }
    }
    Ok(format!("module BLAKE3 matches {} on both boots", img.display()))
}

/// The terminal's `TIOCGWINSZ` (`lxtest desktop`'s `winsize` line) must be
/// the framebuffer console's grid from the kernel's `framebuffer` boot line
/// (`console CxR cells`), on every run.
fn check_winsize(log: &str) -> std::result::Result<(), String> {
    let grid = log
        .lines()
        .filter(|l| l.trim_start().starts_with("framebuffer "))
        .find_map(|l| l.split(", console ").nth(1)?.trim_end().strip_suffix(" cells"))
        .and_then(|g| g.trim().split_once('x'))
        .ok_or("no `console CxR cells` on the framebuffer boot line")?;
    let want = format!("desktop: winsize ok   {} rows x {} columns", grid.1, grid.0);
    let runs = log.lines().filter(|l| l.starts_with("desktop: winsize ")).collect::<Vec<_>>();
    if runs.is_empty() {
        return Err("no `desktop: winsize` line".into());
    }
    match runs.iter().find(|l| !l.starts_with(&want)) {
        Some(l) => Err(format!("terminal size {l:?} is not the console grid ({want:?})")),
        None => Ok(()),
    }
}

/// A foreign drive's image: every 512-byte block names itself, the rest is
/// a pattern (no AetherionFS superblock: the kernel must leave it alone).
fn foreign_disk(mib: u64) -> Vec<u8> {
    let mut img = vec![0u8; (mib << 20) as usize];
    for (lba, block) in img.chunks_mut(512).enumerate() {
        for (i, b) in block.iter_mut().enumerate() {
            *b = (lba * 7 + i) as u8 ^ 0x5A;
        }
        let tag = format!("FOREIGN DRIVE, NOT AETHERION: LBA {lba}\n");
        block[..tag.len()].copy_from_slice(tag.as_bytes());
    }
    img
}

/// What `lxtest logs` leaves in `RECORD00.LOG` after boot `n`: its header
/// line, its payload across a block boundary, the short write's 16 bytes at
/// the end; zero elsewhere (the image ships the files zeroed).
fn expected_record(n: u64, size: usize) -> Vec<u8> {
    let mut r = vec![0u8; size];
    let head = format!("aetherion-log v1 boot {n}\n");
    r[..head.len()].copy_from_slice(head.as_bytes());
    for (i, b) in r[4000..4600].iter_mut().enumerate() {
        *b = (n as usize * 31 + i) as u8;
    }
    r[size - 16..].fill(0xEE);
    r
}

/// The boot stick after `boots` boots of a log case: every changed byte
/// lies inside a record file of its `SOVLOGS` partition or inside its
/// `SOVDATA` partition (so the GPT, the ESP and the log volume's boot
/// sector, FATs and directory are byte-identical), `RECORD00.LOG` reads
/// back (through the host's own FAT reader) what the last boot wrote, every
/// other record is untouched, and the `/data` volume (mounted here with
/// cherub-fs) counts `boots` in `/boots`.
/// The self-test stick's `/data` passphrase (the kernel's self-test gives
/// the same to `lxtest unlock`).
const SELFTEST_DATA_PASSPHRASE: &str = "aetherion self-test data passphrase";
/// The self-test stick's Argon2id cost (KiB, passes): small for QEMU.
const SELFTEST_DATA_ARGON2: (u32, u32) = (8192, 2);

fn check_log_writes(
    before: &[u8],
    after: &[u8],
    boots: u64,
    passphrase: Option<&[u8]>,
) -> std::result::Result<String, String> {
    if before.len() != after.len() {
        return Err(format!("{} bytes became {}", before.len(), after.len()));
    }
    let records = usb::log_records(before)?;
    if usb::log_records(after)? != records {
        return Err("the SOVLOGS directory or a cluster chain changed".into());
    }
    let data = usb::partition_range(before, usb::DATA_PART_NAME, usb::DATA_TYPE)?;
    if usb::partition_range(after, usb::DATA_PART_NAME, usb::DATA_TYPE)? != data {
        return Err("the SOVDATA partition entry changed".into());
    }
    let in_data = |off: u64| off >= data.0 && off < data.0 + data.1;
    let (mut changed, mut first, mut data_changed) = (0u64, None, 0u64);
    for (c, (a, b)) in before.chunks(4096).zip(after.chunks(4096)).enumerate() {
        if a == b {
            continue;
        }
        for (i, (x, y)) in a.iter().zip(b).enumerate() {
            if x != y {
                let off = (c * 4096 + i) as u64;
                if in_data(off) {
                    data_changed += 1;
                    continue;
                }
                if !records.iter().any(|r| r.covers(off, 1)) {
                    return Err(format!(
                        "byte {off} (LBA {}) changed outside every SOVLOGS record file and SOVDATA",
                        off / 512
                    ));
                }
                changed += 1;
                first.get_or_insert(off);
            }
        }
    }
    let rec = records.iter().find(|r| r.name == "RECORD00.LOG").ok_or("no RECORD00.LOG")?;
    let got = rec.read(after);
    if got != expected_record(boots, got.len()) {
        let head = String::from_utf8_lossy(&got[..got.len().min(40)]).into_owned();
        return Err(format!("RECORD00.LOG is not boot {boots}'s record (starts {head:?})"));
    }
    for r in records.iter().filter(|r| r.name != "RECORD00.LOG") {
        if r.read(after) != r.read(before) {
            return Err(format!("{} changed", r.name));
        }
    }
    let vol = &after[data.0 as usize..(data.0 + data.1) as usize];
    let count = disk::read_volume_file(vol, "/boots", passphrase).map_err(|e| format!("SOVDATA: {e}"))?;
    if count != format!("{boots}\n").as_bytes() {
        return Err(format!("/data/boots reads {:?} after boot {boots}", String::from_utf8_lossy(&count)));
    }
    if disk::read_volume_file(vol, "/README", passphrase)? != disk::DATA_README.as_bytes() {
        return Err("/data/README changed".into());
    }
    let mut how = "mounts";
    if passphrase.is_some() {
        if vol.windows(disk::DATA_README.len()).any(|w| w == disk::DATA_README.as_bytes()) {
            return Err("/data/README in clear on the stick".into());
        }
        if disk::read_volume_file(vol, "/README", Some(b"not the passphrase")).is_ok() {
            return Err("SOVDATA unlocks with a wrong passphrase".into());
        }
        how = "unlocks (and refuses a wrong passphrase) and mounts";
    }
    Ok(format!(
        "boot stick: {changed} bytes changed in RECORD00.LOG (from LBA {}), which reads \"aetherion-log v1 boot {boots}\" on the host, and {data_changed} inside SOVDATA, whose AetherionFS {how} on the host with /boots = {boots}{}; GPT, ESP and FAT metadata byte-identical",
        first.map_or(0, |o| o / 512),
        if passphrase.is_some() { ", no plaintext README on the stick" } else { "" }
    ))
}

fn selftest(opts: &Opts) -> Result {
    if opts.list {
        for c in SELFTESTS {
            let la57 = if c.no_la57 { ", la57=off" } else { "" };
            println!("{:<15} feature selftest-{} (RAM {}{la57})", c.name, c.feature, c.memory);
        }
        return Ok(());
    }
    let cases: Vec<&SelfTest> = if opts.positional.is_empty() {
        SELFTESTS.iter().collect()
    } else {
        opts.positional
            .iter()
            .map(|n| {
                SELFTESTS
                    .iter()
                    .find(|c| c.name == n)
                    .ok_or_else(|| format!("unknown selftest {n:?}; known: {}", selftest_names()))
            })
            .collect::<Result<_>>()?
    };

    let logs = out_dir().join("selftest");
    fs::create_dir_all(&logs).map_err(|e| e.to_string())?;
    let mut failed = Vec::new();
    for case in &cases {
        let mut qemu_extra: Vec<OsString> = case.qemu.iter().map(OsString::from).collect();
        let decoy = (case.usb && case.decoy_stick).then(|| logs.join(format!("{}-decoy.img", case.name)));
        if let Some(d) = &decoy {
            qemu_extra.push("-drive".into());
            qemu_extra.push(format!("if=none,id=decoy,format=raw,file={}", d.display()).into());
            qemu_extra.push("-device".into());
            qemu_extra.push("usb-storage,bus=xhci.0,port=1,drive=decoy".into());
        }
        if case.hid_input {
            let devices: &[&str] = if case.feature == "hub" { &HUB_DEVICES } else { &XHCI_DEVICES };
            qemu_extra.extend(devices.iter().map(OsString::from));
        }
        // A USB case's `<case>.img` is its boot stick.
        let nvme_img = logs.join(format!("{}{}.img", case.name, if case.usb { "-nvme" } else { "" }));
        if case.disk_mib > 0 {
            // A fresh sparse image every run; the IOMMU device (if any) comes first.
            let img = nvme_img.clone();
            if case.linux {
                disk::make_linux_disk(&img, case.disk_mib)?;
            } else if case.logs {
                fs::write(&img, foreign_disk(case.disk_mib)).map_err(|e| format!("{}: {e}", img.display()))?;
            } else {
                let file = fs::File::create(&img).map_err(|e| format!("{}: {e}", img.display()))?;
                file.set_len(case.disk_mib << 20).map_err(|e| e.to_string())?;
            }
            let lane = (case.lane_mib > 0)
                .then(|| {
                    let lane = logs.join(format!("{}-lane.img", case.name));
                    let file = fs::File::create(&lane).map_err(|e| format!("{}: {e}", lane.display()))?;
                    file.set_len(case.lane_mib << 20).map_err(|e| e.to_string())?;
                    Ok::<_, String>(lane)
                })
                .transpose()?;
            let kv = (case.kv_mib > 0)
                .then(|| {
                    let kv = logs.join(format!("{}-kv.img", case.name));
                    let file = fs::File::create(&kv).map_err(|e| format!("{}: {e}", kv.display()))?;
                    file.set_len(case.kv_mib << 20).map_err(|e| e.to_string())?;
                    Ok::<_, String>(kv)
                })
                .transpose()?;
            qemu_extra.extend(nvme_args(&img, lane.as_deref(), kv.as_deref()));
        }
        let qmp = logs.join(format!("{}.qmp", case.name));
        let ppm = logs.join(format!("{}.ppm", case.name));
        if case.screenshot || case.hid_input {
            let _ = fs::remove_file(&qmp);
            qemu_extra.push("-qmp".into());
            qemu_extra.push(format!("unix:{},server=on,wait=off", qmp.display()).into());
        }
        let rootfs = if case.ramroot || case.logs {
            let img = logs.join(format!("{}-rootfs.img", case.name));
            disk::make_linux_disk(&img, LINUX_DISK_MIB)?;
            Some(img)
        } else {
            None
        };
        // The stick's `/data` is encrypted (cheaply: QEMU).
        let passphrase_file = case
            .logs
            .then(|| {
                let f = logs.join(format!("{}-passphrase.txt", case.name));
                fs::write(&f, format!("{SELFTEST_DATA_PASSPHRASE}\n")).map(|()| f).map_err(|e| e.to_string())
            })
            .transpose()?;
        let case_opts = Opts {
            rootfs_image: rootfs.clone(),
            logs: case.logs,
            data: case.logs,
            passphrase_file,
            data_argon2: case.logs.then_some(SELFTEST_DATA_ARGON2),
            release: opts.release,
            headless: true,
            no_kvm: opts.no_kvm,
            selftest: Some(case.feature.to_owned()),
            memory: Some(case.memory.to_owned()),
            no_la57: case.no_la57,
            no_x2apic: case.no_x2apic,
            smp: Some(case.smp.to_owned()),
            qemu_extra,
            ..Opts::default()
        };
        let (iso, img);
        let media = if case.usb {
            img = logs.join(format!("{}.img", case.name));
            usb_image(&case_opts, &img)?;
            if let Some(d) = &decoy {
                let note = b"A bootable copy of the self-test stick with another GPT disk GUID: never the boot disk.\n";
                usb_image_with(&case_opts, d, &[("DECOY.TXT", note.to_vec())])?;
            }
            Media::Usb(&img)
        } else {
            iso = self::iso(&case_opts)?;
            Media::Iso(&iso)
        };
        let medium_digest = |m: &Media<'_>| -> Result<String> {
            let path = match m {
                Media::Iso(p) | Media::Usb(p) => p,
            };
            fs::read(path).map(|b| hex(cherub_fs::blake3::hash(&b).as_bytes())).map_err(|e| e.to_string())
        };
        let medium_before = if (case.ramroot || case.usb) && !case.logs { Some(medium_digest(&media)?) } else { None };
        let file_digest =
            |p: &Path| fs::read(p).map(|b| hex(cherub_fs::blake3::hash(&b).as_bytes())).map_err(|e| e.to_string());
        let decoy_before = decoy.as_deref().map(file_digest).transpose()?;
        // The boot stick's bytes (log cases compare them byte for byte) and
        // the foreign NVMe drive's digest.
        let stick_before = match (&media, case.logs) {
            (Media::Usb(p), true) => Some(fs::read(p).map_err(|e| format!("{}: {e}", p.display()))?),
            _ => None,
        };
        let nvme_before = (case.logs && case.disk_mib > 0).then(|| file_digest(&nvme_img)).transpose()?;
        let started = Instant::now();
        let shot = case.screenshot.then_some((qmp.as_path(), ppm.as_path()));
        let input = case.hid_input.then_some(qmp.as_path());
        let (code, raw, taken) = run_watched(qemu_command(&case_opts, &media)?, selftest_timeout(case), shot, input)?;
        let log = strip_ansi(&raw);
        let log_path = logs.join(format!("{}.log", case.name));
        fs::write(&log_path, &log).map_err(|e| e.to_string())?;
        let mut problems = check_selftest(case, code, &log, guest_la57(opts));
        let mut notes = Vec::new();
        // The kernel measured itself into PCR 8 exactly as xtask computes it
        // from the ELF (the value `repro` publishes).
        if let Some(logged) = repro::logged_pcr8(&log) {
            match repro::kernel_measurement(&kernel_elf(opts.release)) {
                Ok((_, pcr)) if hex(&pcr[..4]) == logged => {}
                Ok((_, pcr)) => {
                    problems.push(format!("PCR 8: the kernel measured {logged}.., the ELF gives {}", hex(&pcr)))
                }
                Err(e) => problems.push(format!("PCR 8 from the kernel ELF: {e}")),
            }
        }
        if case.screenshot {
            match (taken, screen::ready_size(&log)) {
                (Some(Ok(())), Some((w, h))) => {
                    match fs::read(&ppm)
                        .map_err(|e| format!("{}: {e}", ppm.display()))
                        .and_then(|b| screen::verify(&b, w, h))
                    {
                        Ok(note) => notes.push(note),
                        Err(e) => problems.push(format!("screenshot: {e} ({})", ppm.display())),
                    }
                }
                (Some(Err(e)), _) => problems.push(format!("screenshot: {e}")),
                _ => problems.push("screenshot: the guest never reported its picture ready".into()),
            }
            let _ = fs::remove_file(&qmp);
        }
        if problems.is_empty() && !case.reboot_expect.is_empty() {
            // Same image, same kernel: what the first boot left must be found.
            let again = SelfTest { expect: case.reboot_expect, reboot_expect: &[], ..**case };
            let (code, raw) = run_captured(qemu_command(&case_opts, &media)?, selftest_timeout(case))?;
            let log = strip_ansi(&raw);
            fs::write(logs.join(format!("{}-reboot.log", case.name)), &log).map_err(|e| e.to_string())?;
            problems.extend(
                check_selftest(&again, code, &log, guest_la57(opts)).into_iter().map(|p| format!("second boot: {p}")),
            );
            if case.ramroot
                && let Some(img) = &rootfs
            {
                let first = fs::read_to_string(&log_path).unwrap_or_default();
                match check_ramroot(img, &[&first, &log]) {
                    Ok(note) => notes.push(note),
                    Err(e) => problems.push(e),
                }
            }
        }
        if let Some(before) = &medium_before
            && problems.is_empty()
        {
            let after = medium_digest(&media)?;
            let boots = if case.reboot_expect.is_empty() { "the boot" } else { "both boots" };
            if &after == before {
                notes.push(format!("boot medium unchanged after {boots} (BLAKE3 {}...)", &after[..16]));
            } else {
                problems.push(format!("the boot medium changed: BLAKE3 {before} -> {after}"));
            }
        }
        if let (Media::Usb(p), Some(before)) = (&media, &stick_before)
            && problems.is_empty()
        {
            let boots = if case.reboot_expect.is_empty() { 1 } else { 2 };
            match fs::read(p)
                .map_err(|e| e.to_string())
                .and_then(|after| check_log_writes(before, &after, boots, Some(SELFTEST_DATA_PASSPHRASE.as_bytes())))
            {
                Ok(note) => notes.push(note),
                Err(e) => problems.push(format!("boot stick: {e}")),
            }
        }
        if let Some(before) = &nvme_before
            && problems.is_empty()
        {
            let after = file_digest(&nvme_img)?;
            if &after == before {
                notes.push(format!("foreign NVMe drive never written (BLAKE3 {}...)", &after[..16]));
            } else {
                problems.push(format!("the NVMe drive changed: BLAKE3 {before} -> {after}"));
            }
        }
        if let (Some(d), Some(before)) = (&decoy, &decoy_before)
            && problems.is_empty()
        {
            let after = file_digest(d)?;
            if &after == before {
                notes.push(format!("second stick never written (BLAKE3 {}...)", &after[..16]));
            } else {
                problems.push(format!("the second stick changed: BLAKE3 {before} -> {after}"));
            }
        }
        let secs = started.elapsed().as_secs_f32();
        if problems.is_empty() {
            println!("selftest {:<15} PASS  ({:.1}s, {})", case.name, secs, describe_exit(code.unwrap_or(-1)));
            for n in &notes {
                println!("    {n}");
            }
        } else {
            println!("selftest {:<15} FAIL  ({:.1}s) log: {}", case.name, secs, log_path.display());
            for p in &problems {
                println!("    - {p}");
            }
            failed.push(case.name);
        }
    }
    if failed.is_empty() {
        println!("xtask: all {} selftests passed (logs in {})", cases.len(), logs.display());
        Ok(())
    } else {
        Err(format!("selftests failed: {}", failed.join(", ")))
    }
}

// --------------------------------------------------------------------------
// Misc
// --------------------------------------------------------------------------

fn test() -> Result {
    let host = host_triple()?;
    status(cargo().current_dir(root()).args([
        "test",
        "--target",
        &host,
        "-p",
        "seraph-frame",
        "-p",
        "seraph-console",
        "-p",
        "cherub-mm",
        "-p",
        "cherub-cap",
        "-p",
        "ophanim-agent",
        "-p",
        "seraph-hal",
        "-p",
        "power-iommu",
        "-p",
        "dominion-ring",
        "-p",
        "dominion-bus",
        "-p",
        "seraph-nvme",
        "-p",
        "seraph-gpu",
        "-p",
        "cherub-fs",
        "-p",
        "virtue-linux",
        "-p",
        "dominion-npu",
        "-p",
        "dominion-kv",
        "-p",
        "cherub-crypto",
        "-p",
        "ophanim-attest",
        "-p",
        "power-ext",
        "-p",
        "ophanim-snap",
        "-p",
        "virtue-win32",
        "-p",
        "virtue-adapt",
        "-p",
        "seraph-hv",
        "-p",
        "power-net-mesh",
        "-p",
        "seraph-usb",
        "-p",
        "xtask",
    ]))
}

fn fetch_limine() -> Result {
    let dir = limine_dir();
    if dir.exists() {
        println!("xtask: {} already exists", dir.display());
        return Ok(());
    }
    status(Command::new("git").args(["clone", "--depth=1", "--branch", LIMINE_BRANCH, LIMINE_REPO]).arg(&dir))
}

#[cfg(test)]
mod date_tests {
    use super::*;

    #[test]
    fn civil_dates() {
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(utc_date(1_767_225_600), "2026-01-01");
        assert_eq!(utc_date(951_782_400), "2000-02-29");
        assert_eq!(utc_date(1_798_761_599), "2026-12-31");
        assert!(check_rtc_date("  rtc         1999-01-01 00:00:00 UTC").is_err());
        assert!(check_rtc_date("no clock").is_err());
    }
}

#[cfg(test)]
mod rootfs_tests {
    use super::*;

    #[test]
    fn limine_conf_gains_the_module_after_the_kernel() {
        let conf =
            "timeout: 0\n\n/Aetherion Framekernel\n    protocol: limine\n    path: boot():/boot/aetherion-kernel\n";
        let out = with_module(conf).expect("kernel line");
        assert!(out.ends_with("    path: boot():/boot/aetherion-kernel\n    module_path: boot():/boot/rootfs.img\n"));
        assert!(with_module("timeout: 0\n").is_err(), "no kernel entry");
        // The real file: exactly one module line.
        let real = String::from_utf8(limine_conf(true).expect("conf")).expect("utf-8");
        assert_eq!(real.matches("module_path:").count(), 1);
        assert!(!String::from_utf8(limine_conf(false).expect("conf")).expect("utf-8").contains("module_path"));
    }

    #[test]
    fn ramroot_digest_must_match_the_image() {
        let dir = std::env::temp_dir().join(format!("aetherion-xtask-{}", std::process::id()));
        fs::create_dir_all(&dir).expect("dir");
        let img = dir.join("rootfs.img");
        fs::write(&img, b"not really a volume").expect("write");
        let good = format!(
            "BLAKE3 {} unchanged after writes and a commit",
            hex(cherub_fs::blake3::hash(b"not really a volume").as_bytes())
        );
        assert!(check_ramroot(&img, &[&good, &good]).is_ok());
        assert!(check_ramroot(&img, &[&good, "BLAKE3 00 unchanged after writes and a commit"]).is_err());
        let _ = fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod winsize_tests {
    use super::*;

    #[test]
    fn terminal_size_must_match_the_console_grid() {
        let boot = "  framebuffer 1280x800 32bpp (r8@16 g8@8 b8@0), console 160x50 cells\n";
        let ok = "desktop: winsize ok   50 rows x 160 columns (1280x800 px), TIOCSWINSZ round-trips\n";
        assert_eq!(check_winsize(&format!("{boot}{ok}{ok}")), Ok(()));
        let stale = "desktop: winsize ok   25 rows x 80 columns (0x0 px), TIOCSWINSZ round-trips\n";
        assert!(check_winsize(&format!("{boot}{ok}{stale}")).is_err(), "every run must match");
        assert!(check_winsize(&format!("{boot}desktop: winsize FAILED: TIOCGWINSZ: x\n")).is_err());
        assert!(check_winsize(ok).is_err(), "no framebuffer line");
        assert!(check_winsize(boot).is_err(), "no winsize line");
    }
}

#[cfg(test)]
mod log_check_tests {
    use super::*;

    #[test]
    fn only_record_bytes_may_change() {
        let spec = usb::LogSpec::records(LOG_PART_MIB, LOG_RECORDS, LOG_RECORD_BYTES);
        let pass = SELFTEST_DATA_PASSPHRASE.as_bytes();
        let lock =
            disk::DataLock { passphrase: pass.to_vec(), params: cherub_fs::crypt::Params { m_kib: 64, t: 1, p: 1 } };
        let vol = disk::make_data_volume(4, Some(&lock)).unwrap();
        let files = [("boot/aetherion-kernel", vec![9; 4096])];
        let before = usb::build_image_with(&files, 64, Some(&spec), Some(&vol)).unwrap();
        let (data_at, data_len) = usb::partition_range(&before, usb::DATA_PART_NAME, usb::DATA_TYPE).unwrap();
        // What `lxtest data` leaves on the volume after boot `n`.
        let count = |img: &mut Vec<u8>, n: u64| {
            let blocks = data_len / cherub_fs::BLOCK_SIZE as u64;
            let mut d = cherub_fs::MemDisk::new(blocks);
            use cherub_fs::BlockDevice;
            d.write_blocks(0, &img[data_at as usize..(data_at + data_len) as usize]).unwrap();
            let vk = cherub_fs::AetherionFs::unlock(&mut d, pass, &mut || {}).unwrap();
            let mut fs = cherub_fs::AetherionFs::mount_unlocked(d, &vk).unwrap();
            fs.write_file("/boots", format!("{n}\n").as_bytes()).unwrap();
            fs.commit().unwrap();
            let d = fs.unmount().unwrap();
            let bytes: Vec<u8> = (0..blocks).flat_map(|b| d.block(b)).collect();
            img[data_at as usize..(data_at + data_len) as usize].copy_from_slice(&bytes);
        };
        let rec = usb::log_records(&before).unwrap().into_iter().find(|r| r.name == "RECORD00.LOG").unwrap();
        let (at, len) = rec.ranges[0];
        let write = |img: &mut Vec<u8>, n: u64| {
            img[at as usize..(at + len) as usize].copy_from_slice(&expected_record(n, len as usize));
        };
        let mut after = before.clone();
        write(&mut after, 2);
        assert!(check_log_writes(&before, &after, 2, Some(pass)).unwrap_err().contains("/boots"), "no count on /data");
        count(&mut after, 1);
        assert!(check_log_writes(&before, &after, 2, Some(pass)).unwrap_err().contains("/data/boots reads"));
        count(&mut after, 2);
        let note = check_log_writes(&before, &after, 2, Some(pass)).unwrap();
        assert!(note.contains("in RECORD00.LOG") && note.contains("boot 2") && note.contains("/boots = 2"), "{note}");
        assert!(note.contains("no plaintext README"), "{note}");
        assert!(check_log_writes(&before, &after, 2, Some(b"wrong")).is_err(), "the wrong passphrase");
        assert!(check_log_writes(&before, &after, 1, Some(pass)).is_err(), "boot 1's record expected");
        assert!(check_log_writes(&before, &before, 1, Some(pass)).is_err(), "nothing written");
        // A byte anywhere else is caught: the ESP, the GPT, a FAT, another record.
        for off in [600u64, 2048 * 512 + 100, at - 1, at + len] {
            let mut bad = after.clone();
            bad[off as usize] ^= 1;
            assert!(check_log_writes(&before, &bad, 2, Some(pass)).is_err(), "byte {off}");
        }
        let fat = usb::log_records(&before).unwrap()[0].ranges[0].0 - 1;
        let mut bad = after.clone();
        bad[fat as usize] ^= 0x80;
        assert!(check_log_writes(&before, &bad, 2, Some(pass)).is_err(), "byte before the data area");
        // The SOVDATA entry itself is metadata: a byte of it is caught.
        let mut bad = after.clone();
        bad[1024 + 256 + 60] ^= 1;
        assert!(check_log_writes(&before, &bad, 2, Some(pass)).is_err(), "SOVDATA's GPT entry");
        // The foreign drive names its blocks.
        let d = foreign_disk(1);
        assert!(d.starts_with(b"FOREIGN DRIVE, NOT AETHERION: LBA 0\n") && d.len() == 1 << 20);
    }
}
