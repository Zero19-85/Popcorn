//! `cargo xtask <command>`: Popcorn's host-side build runner.
//!
//! Std-only on purpose: no crates.io dependencies in the build path.

#![forbid(unsafe_code)]

use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

const KERNEL_TARGET: &str = "x86_64-unknown-none";
const KERNEL_BIN: &str = "popcorn-kernel";
const LIMINE_REPO: &str = "https://github.com/limine-bootloader/limine.git";
const LIMINE_BRANCH: &str = "v8.x-binary";
/// The only crate allowed to contain `unsafe` code.
const FRAME_CRATE: &str = "popcorn-frame";

const USAGE: &str = "\
usage: cargo xtask <command> [options]

commands:
  build          check guardrails, build the kernel ELF
  iso            build + package a UEFI-only Limine ISO (target/popcorn/popcorn.iso)
  run            iso + boot it in qemu-system-x86_64 with OVMF
  test           run host unit tests for the hardware-independent crates
  check-unsafe   verify framekernel unsafe-code guardrails
  fetch-limine   clone the Limine binary release into ./limine

options:
  --release      build the kernel with the release profile
  --headless     (run) no display window; serial on stdio only
  --no-kvm       (run) force TCG even if /dev/kvm is usable
  -- <args>      (run) extra arguments passed straight to QEMU

environment overrides:
  LIMINE_DIR, OVMF_CODE, OVMF_VARS, QEMU (binary path)";

type Result<T = ()> = std::result::Result<T, String>;

#[derive(Default)]
struct Opts {
    release: bool,
    headless: bool,
    no_kvm: bool,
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
            Some("--") => opts.qemu_extra.extend(args.by_ref()),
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
        Some("check-unsafe") => check_unsafe(),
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
    root().join("target").join("popcorn")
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

/// Enforce the framekernel rule: only popcorn-frame may contain unsafe code.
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
    if problems.is_empty() {
        println!("xtask: unsafe guardrails ok (only {FRAME_CRATE} may contain unsafe code)");
        Ok(())
    } else {
        Err(format!("framekernel guardrail violations:\n  {}", problems.join("\n  ")))
    }
}

// --------------------------------------------------------------------------
// Build + packaging
// --------------------------------------------------------------------------

fn build(opts: &Opts) -> Result<PathBuf> {
    check_unsafe()?;
    let mut cmd = cargo();
    cmd.current_dir(root()).args(["build", "--package", KERNEL_BIN, "--target", KERNEL_TARGET]);
    if opts.release {
        cmd.arg("--release");
    }
    status(&mut cmd)?;
    let profile = if opts.release { "release" } else { "debug" };
    let elf = root().join("target").join(KERNEL_TARGET).join(profile).join(KERNEL_BIN);
    verify_elf(&elf)?;
    println!("xtask: kernel {}", elf.display());
    Ok(elf)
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
    copy(&root().join("boot/limine.conf"), &iso_root.join("boot/limine/limine.conf"))?;
    copy(&limine.join("limine-uefi-cd.bin"), &iso_root.join("boot/limine/limine-uefi-cd.bin"))?;
    copy(&limine.join("BOOTX64.EFI"), &iso_root.join("EFI/BOOT/BOOTX64.EFI"))?;

    let iso = out.join("popcorn.iso");
    let output = Command::new("xorriso")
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

// --------------------------------------------------------------------------
// QEMU
// --------------------------------------------------------------------------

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

fn run(opts: &Opts) -> Result {
    let iso = iso(opts)?;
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
    cmd.args(["-machine", "q35", "-m", "512M", "-smp", "2"])
        .args(["-no-reboot", "-serial", "stdio"])
        .arg("-drive")
        .arg(format!("if=pflash,format=raw,unit=0,readonly=on,file={}", code.display()))
        .arg("-drive")
        .arg(format!("if=pflash,format=raw,unit=1,file={}", vars.display()))
        .arg("-cdrom")
        .arg(&iso);

    if !opts.no_kvm && kvm_usable() {
        cmd.args(["-enable-kvm", "-cpu", "host"]);
    } else {
        if !opts.no_kvm {
            eprintln!(
                "xtask: /dev/kvm not accessible, using TCG (slow). Fix: `sudo usermod -aG kvm $USER`, then restart WSL (`wsl --shutdown`)."
            );
        }
        // TCG's `max` model implements AVX2/BMI/FMA, satisfying x86-64-v3.
        cmd.args(["-cpu", "max"]);
    }
    if opts.headless {
        cmd.args(["-display", "none"]);
    }
    cmd.args(&opts.qemu_extra);

    println!("xtask: booting (close the QEMU window or press Ctrl-C to stop)");
    status(&mut cmd)
}

// --------------------------------------------------------------------------
// Misc
// --------------------------------------------------------------------------

fn test() -> Result {
    let host = host_triple()?;
    status(cargo().current_dir(root()).args(["test", "--target", &host, "-p", "popcorn-console", "-p", "popcorn-mm"]))
}

fn fetch_limine() -> Result {
    let dir = limine_dir();
    if dir.exists() {
        println!("xtask: {} already exists", dir.display());
        return Ok(());
    }
    status(Command::new("git").args(["clone", "--depth=1", "--branch", LIMINE_BRANCH, LIMINE_REPO]).arg(&dir))
}
