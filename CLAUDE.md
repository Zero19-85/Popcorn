# Popcorn — 64-bit bare-metal Rust framekernel

`#![no_std]`, target `x86_64-unknown-none`, hardware floor **x86-64-v3**.
Booted exclusively by **Limine (base revision 3) on UEFI**.

## Non-negotiable rules

### 1. Framekernel unsafe boundary
- **`popcorn-frame` is the only crate permitted to contain `unsafe` code**: raw
  pointers, inline/naked asm, port I/O, MSRs, control registers, `link_section`,
  `no_mangle`/`export_name`, `UnsafeCell` + `unsafe impl Sync`, etc.
- **Every other crate** (`popcorn-kernel`, `popcorn-hal`, `popcorn-mm`,
  `popcorn-console`, `xtask`, and any new crate) MUST have:
  - `#![forbid(unsafe_code)]` at the top of its `lib.rs`/`main.rs`, and
  - `[lints] workspace = true` in its `Cargo.toml` (workspace lints forbid `unsafe_code`).
- Never weaken this: no `#[allow(unsafe_code)]`, no `allow_internal_unsafe`, no
  `asm!`/`global_asm!` outside the frame. Do not move code into the frame just
  to get `unsafe`; first try to express it safely.
- `popcorn-frame` itself does **not** inherit workspace lints; it sets its own.
- `cargo xtask check-unsafe` enforces these rules and runs on every `build`/`iso`/`run`.

### 2. Rules inside `popcorn-frame`
- Every `unsafe` block has a `// SAFETY:` comment (`clippy::undocumented_unsafe_blocks = deny`).
- Every `unsafe fn` documents its contract under `# Safety`; prefer `pub(crate)` for them.
- Export **safe and sound** APIs only: no caller of a safe frame function may be able
  to cause UB, whatever arguments it passes. Bounds-check, validate, copy out.
- Keep primitives minimal. Policy (what to do when a check fails, what to
  print, etc.) belongs in the safe crates; the frame provides mechanism.
- Shared hardware memory is exposed as atomics (e.g. framebuffer = `&'static [AtomicU32]`),
  so safe code can use it lock-free without data races.
- `entry_point!` (which uses `allow_internal_unsafe`) is the one sanctioned way for
  the kernel to register its entry; do not add other `allow_internal_unsafe` macros
  without an explicit design decision.

### 3. Boot / execution model
- Ring 0 is **64-bit long mode only**, entered via **UEFI + Limine Boot Protocol**.
- **No** legacy BIOS, MBR, El Torito BIOS image, `limine bios-install`, real/protected
  mode, multiboot, or any 32-bit Ring-0 code. The ISO is UEFI-only.
- Kernel is an ELF64 higher-half executable at `0xffffffff80000000`
  (`code-model=kernel`, `relocation-model=static`); `xtask` rejects anything else.
- Ring-0 code uses the target's soft-float ABI: **no SSE/AVX in the kernel**.
  x86-64-v3 is verified via CPUID at boot; only its non-SIMD integer extensions
  (popcnt, lzcnt, bmi1/2, movbe, cx16) are enabled for kernel codegen.

## Layout
```
crates/popcorn-frame    unsafe TCB: Limine requests + _start, framebuffer mapping, COM1, cpuid/hlt
crates/popcorn-hal      safe device services: lock-free framebuffer text console, Terminus 8x16 font
crates/popcorn-mm       safe memory-map validation/accounting (allocators: Phase 2)
crates/popcorn-console  safe lock-free MPSC crash ring buffer + non-blocking drain pipe
crates/popcorn-kernel   safe kernel core: entry (kmain), console wiring, panic handler, linker.ld
xtask                   host build runner (std only, no crates.io deps)
boot/limine.conf        Limine config (copied into the ISO)
limine/                 Limine v8.x binary release (git-ignored; `cargo xtask fetch-limine`)
```

## Commands
```
cargo build                    # kernel graph for x86_64-unknown-none (xtask excluded)
cargo xtask build [--release]  # guardrails + kernel ELF + ELF sanity check
cargo xtask iso                # target/popcorn/popcorn.iso (UEFI-only, xorriso)
cargo xtask run [--headless] [--no-kvm] [-- <qemu args>]   # QEMU q35 + OVMF pflash, serial on stdio
cargo xtask test               # host unit tests (popcorn-console, popcorn-mm)
cargo xtask check-unsafe       # framekernel guardrails only
cargo clippy --workspace --exclude xtask && cargo fmt --all
```
Before declaring kernel work done: `cargo xtask check-unsafe`, `cargo xtask test`,
clippy clean, and `cargo xtask run --headless` boots to the banner without panic.

## Conventions
- Kernel output: `kprint!`/`kprintln!` → crash ring → serial + framebuffer. Never
  block or spin waiting on another CPU in logging or panic paths.
- Hardware-independent logic goes in crates that are testable on the host
  (`#![cfg_attr(not(test), no_std)]`); add host tests to `cargo xtask test`.
- Workspace has **zero external dependencies**. Adding one needs justification
  and must be `no_std`, audited, and must not bring `unsafe` into a non-frame crate's
  own source.
- Toolchain is pinned in `rust-toolchain.toml`; bump it deliberately in its own change.

## Dev environment (current)
Ubuntu 26.04 on WSL2 · QEMU 10.2 · OVMF at `/usr/share/OVMF/OVMF_{CODE,VARS}_4M.fd`
· xorriso 1.5.6 · Limine 8.7.0. If `/dev/kvm` is not accessible xtask falls back to
TCG (`-cpu max`); fix with `sudo usermod -aG kvm $USER` then `wsl --shutdown`.
Overrides: `LIMINE_DIR`, `OVMF_CODE`, `OVMF_VARS`, `QEMU`.
