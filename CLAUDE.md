# Popcorn — 64-bit bare-metal Rust framekernel

`#![no_std]`, target `x86_64-unknown-none`, hardware floor **x86-64-v3**.
Booted exclusively by **Limine (base revision 3) on UEFI**.

## Non-negotiable rules

### 1. Framekernel unsafe boundary
- **`popcorn-frame` is the only crate permitted to contain `unsafe` code**: raw
  pointers, inline/naked asm, port I/O, MSRs, control registers, `link_section`,
  `no_mangle`/`export_name`, `UnsafeCell` + `unsafe impl Sync`, etc.
- **Every other crate** (`popcorn-kernel`, `popcorn-hal`, `popcorn-mm`, `popcorn-cap`,
  `popcorn-agent`, `popcorn-console`, `xtask`, and any new crate) MUST have:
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
- Trap handlers registered via `trap::set_handler` get the `TrapFrame` **read-only**.
  Never expose a safe way to modify the saved RIP/CS/RSP/SS/RFLAGS: that would let safe
  code redirect control flow. Frame code that must resume elsewhere does it in the frame.
- The `selftest` feature (deliberate faults, QEMU exit port) is for `cargo xtask selftest`
  only. Never enable it in a normal build.
- **Memory: frame validates, mm decides.** `frame::mem` keeps one state byte per 4 KiB
  frame (FREE/OWNED/PAGE_TABLE/RESERVED) and is the only ground truth for ownership.
  RAM is owned only through an unforgeable `PhysFrame` from `mem::claim` (atomic
  FREE→OWNED). Allocation *policy* (which frame, alignment search, per-CPU hints) lives
  in `popcorn-mm`; never make soundness depend on mm being correct.
- Owned RAM is accessed by copy (`read_u64`/`write_u64`/`zero`, volatile via the HHDM),
  never as `&`/`&mut` handed to safe code, so double-mapped frames can't create UB.
- All page-table writes, CR3/CR0/CR4/EFER/PAT writes and `invlpg` stay in
  `frame::paging`/`frame::cpu`. The only safe mapping API is `paging::map_frame`
  (an owned `PhysFrame`, RO or RW, **never executable**, only into the dynamic window
  slot 448, VA recycled); `paging::unmap` consumes the `KernelMapping`. Heap (slot 449)
  and thread stacks (slot 450) are mapped only by `frame::heap` / `stack::KernelStack`,
  rw- NX. Do not add a safe API that maps an arbitrary physical address or VA, or
  edits a PTE directly.
- Kernel top-level entries (256..511) are all created by `init_kernel_space` and then
  frozen: `AddressSpace::new` copies them into every process root. Never add a kernel
  top-level entry later, and never free a table that hangs directly off a root (empty
  lower tables *are* freed on unmap).
- W^X holds by construction: `PageFlags` has no RWX constructor. Keep it that way.
- **Heap: frame validates, mm decides.** `frame::heap::Arena` keeps 2 bits per 16-byte
  granule (allocated, end-of-block); unmapped pages are all-ones so nothing can be claimed
  there. The mm policy only names ranges and calls `Arena::claim`, receiving an
  unforgeable `HeapBlock`; the `GlobalAlloc` bridge in the frame turns only global-arena
  blocks (checked align/size) into pointers, and `dealloc` re-derives the block from the
  bitmaps. Never expose a safe way to mint a `HeapBlock` for an address (that would free
  live memory), and keep the policy allocation-free.
- **Contexts:** `frame::task` saves callee-saved GPRs + RFLAGS + RSP and switches CR3.
  A suspended context is handed to safe code (`park`) only after it is fully saved, on
  the next context's stack. A dropped suspended `Task` **leaks** its stack (pinned data
  may live there); only a context whose entry function *returned* has its stack freed.
  Single CPU; interrupts stay off across a switch.

### 3. Boot / execution model
- Ring 0 is **64-bit long mode only**, entered via **UEFI + Limine Boot Protocol**.
- **No** legacy BIOS, MBR, El Torito BIOS image, `limine bios-install`, real/protected
  mode, multiboot, or any 32-bit Ring-0 code. The ISO is UEFI-only.
- Kernel is an ELF64 higher-half executable at `0xffffffff80000000`
  (`code-model=kernel`, `relocation-model=static`); `xtask` rejects anything else.
- CPU tables (frame-owned, loaded in `_start` before anything else can fault):
  GDT `null | kcode 0x08 | kdata 0x10 | udata 0x18 | ucode 0x20 | TSS 0x28` (no 32-bit
  segments; user order fixed for `SYSRET` with STAR base 0x10). IST1 = #DF, IST2 = NMI,
  IST3 = #MC. All 256 IDT vectors are present interrupt gates. Legacy 8259 PIC is masked.
- The kernel runs on the frame's boot stack, not Limine's. Every kernel/IST stack has an
  unmapped guard page beneath it, so overflow becomes #PF → #DF on IST1, never a triple
  fault. Don't move #DF off its IST or remove guards; `selftest stack-overflow` checks this.
- Paging: Limine is asked for 5-level (LA57) and falls back to 4-level; the frame
  detects the mode from CR4.LA57 and supports both. `kmain` calls
  `popcorn_mm::init()` then `paging::init_kernel_space()`, which builds Popcorn's root:
  kernel image 4K pages (text r-x, rodata+GOT r--, data/bss/stacks rw- NX, guard pages
  absent), HHDM rw- NX over RAM-like regions with 1G/2M pages (kernel frames aliased r--),
  framebuffer write-combining; then PAT (= Limine's layout), EFER.NXE, CR0.WP, CR3.
  Bootloader-reclaimable memory is not reclaimed yet; tables are BSP-only (no shootdown).
  `kmain` then calls `popcorn_mm::init_heap()` (sizes the arena, registers the policy,
  `reconcile`s the frame bitmap with the frame's boot allocations) and bootstraps the
  `init` agent. Boot allocations taken after `popcorn_mm::init()` must be followed by
  `FrameAllocator::reconcile()`.
- Linker script section symbols (`__text_start`, `__text_end`, `__rodata_end`,
  `__kernel_end`) are page-aligned and drive W^X; keep every output section inside them.
- Ring-0 code uses the target's soft-float ABI: **no SSE/AVX in the kernel**.
  x86-64-v3 is verified via CPUID at boot; only its non-SIMD integer extensions
  (popcnt, lzcnt, bmi1/2, movbe, cx16) are enabled for kernel codegen.

## Layout
```
crates/popcorn-frame    unsafe TCB: Limine requests + _start, GDT/TSS/IST, IDT + entry stubs, trap
                        dispatch, guard-paged stacks + KernelStack, frame ownership (mem), 4/5-level
                        paging, AddressSpace, PTE/W^X encoding, heap granule arena + GlobalAlloc
                        bridge, context switch (task), framebuffer mapping, COM1, CPU regs, selftest
crates/popcorn-hal      safe device services: lock-free framebuffer text console, Terminus 8x16 font
crates/popcorn-mm       safe memory policy: memory-map validation, lock-free bitmap frame allocator
                        (4K/2M/1G aligned, FrameSource), kernel heap policy (slabs + page runs)
crates/popcorn-cap      safe object capabilities: generation-tagged CapIds, attenuating derivation,
                        cascading revocation across tables (host-tested)
crates/popcorn-agent    safe processes/threads/agents: budgets, hash-chained audit ring, Registry
                        (capability-mediated), cooperative round-robin scheduler
crates/popcorn-console  safe lock-free MPSC crash ring buffer + non-blocking drain pipe
crates/popcorn-kernel   safe kernel core: kmain, trap policy (red register dump), panic, selftests, linker.ld
xtask                   host build runner (std only, no crates.io deps)
boot/limine.conf        Limine config (copied into the ISO)
limine/                 Limine v8.x binary release (git-ignored; `cargo xtask fetch-limine`)
```

## Commands
```
cargo build                    # kernel graph for x86_64-unknown-none (xtask excluded)
cargo xtask build [--release]  # guardrails + kernel ELF + ELF sanity check
cargo xtask iso                # target/popcorn/popcorn.iso (UEFI-only, xorriso)
cargo xtask run [--headless] [--no-kvm] [--memory 4G] [--no-la57] [-- <qemu args>]
                               # QEMU q35 + OVMF pflash, serial on stdio
cargo xtask run --selftest ud  # one self-test build interactively (adds isa-debug-exit)
cargo xtask test               # host unit tests (descriptors, paging, heap arena/policy, caps, agents, ring)
cargo xtask selftest [CASE..]  # boot each self-test, check dump + exit code (--list for cases)
cargo xtask check-unsafe       # framekernel guardrails only
cargo clippy --workspace --exclude xtask && cargo fmt --all
```
Before declaring kernel work done: `cargo xtask check-unsafe`, `cargo xtask test`,
clippy clean (also with all `popcorn-kernel/selftest-*` features), `cargo xtask selftest`
all PASS, and `cargo xtask run --headless` boots to the banner without panic.
Self-test logs: `target/popcorn/selftest/<case>.log`. QEMU exit codes: 33 finished,
35 trap dumped, 37 panic, 0 = VM reset (triple fault).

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
