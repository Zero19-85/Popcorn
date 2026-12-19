# Aetherion

**A pure 64-bit, bare-metal Rust framekernel for custom operating systems.**

Created by Bobby "Zero" Spicer.

> **License:** the kernel is `GPL-2.0-only` **with the Syscall, User-Space & Firmware Boundary
> Exception**: apps, games, anti-cheat clients, user-space drivers, device firmware and sandboxed
> Wasm modules that use Aetherion through its documented interfaces are not derived works.
> `cherub-crypto`, `ophanim-attest` and `user/` are `MIT OR Apache-2.0`. GitHub's badge shows
> only the GPL-2.0 base; the full terms are in **[LICENSING.md](LICENSING.md)**.

Aetherion is a new kernel written from scratch in Rust for x86-64. It is not Linux, not a Unix
derivative and not a microkernel wrapper around either. It is a *framekernel*: one small crate,
`seraph-frame`, holds every line of `unsafe` code (page tables, interrupts, DMA, context
switches, VMRUN), and every other crate in the kernel is `#![forbid(unsafe_code)]` safe Rust
that can only reach hardware through the frame's sound APIs. The build checks this on every
`cargo xtask build`.

Aetherion aims to be a foundation for sovereign, auditable operating systems and for device
builders who want a kernel they can read, verify and extend:

- **Small trusted computing base:** only `seraph-frame` can break memory safety.
- **Zero external dependencies:** the kernel workspace uses no crates.io crates. Crypto (BLAKE3,
  SHA-3, ML-KEM-768, ML-DSA-65), the filesystem, the Wasm interpreter and every driver are
  written in-tree.
- **Capabilities everywhere:** every object (files, rings, GPUs, VMs, network streams) is
  reached through generation-tagged, attenuating, revocable capabilities, and every decision is
  recorded in a hash-chained per-agent audit log.
- **Default deny for devices:** every DMA-capable device sits behind an IOMMU domain before bus
  mastering is switched on. No IOMMU, no DMA.
- **Runs existing software:** a Linux personality runs static x86-64 Linux binaries, and native
  Rust fast paths serve Win32/NT primitives to Windows programs running on that personality
  (for example under Wine).

## Status: v4.3.1

Phases 1 to 5 of the roadmap are complete (tag `v3.0.0-roadmap-complete`), and Phase 6 brought the
kernel up on real UEFI hardware with an OS-ready Linux ABI (`v3.1.0`). v3.1.1 boots a complete
system from a USB stick with no installed drive (a root volume shipped as a boot module and kept
in RAM), makes Ctrl+C/Ctrl+D work from a USB keyboard, sizes the terminal to the screen, and
reports its version and commit at boot. v3.1.2 adds what a graphical session on top needs:
pseudo-terminals (`/dev/ptmx`, `/dev/pts/N`) with sessions and controlling terminals, real CPU-time
accounting (`/proc/stat`, `getrusage`, `times`, load averages), keyboard grabs that keep typed text
out of the console, and a console that never draws over a client's scanout. v3.2.0 opens the
kernel's network and capability model to Ring 3: raw-frame lanes, NIC info and block rules on
`/dev/aetherion-net` (a user-space DHCP/ARP/DNS/TCP stack runs on them), `/dev/aetherion-bus` for
calling and serving typed intents, per-process capability scopes (`PR_AETHERION_CAPS`), directory
snapshots with rollback, file modes with the `chmod`/`chown` family, and F13..F24 from USB
keyboards. The Ring-3 ABIs are specified in `docs/abi/`. v3.2.1 adds real process groups
(`setpgid`, `kill` to a group or to everyone, `wait4` by group, `^\` as `SIGQUIT`, `SIG_IGN`
honoured), reads media keys and the Copilot/assistant key (`KEY_ASSISTANT`) from USB keyboards'
Consumer-page report interfaces, and removes the last intermittent one-heap-block differences
from the zero-leak self-tests. v3.3.0 reads keyboards and mice behind USB 2.0 hubs (a desktop's
internal hub, a monitor's or a dock's): route strings up to five hub tiers, transaction
translators for low- and full-speed devices behind high-speed hubs (Single- and Multi-TT), and
hot plug on hub ports. v3.4.0 fills three gaps Linux programs hit: `eventfd` and `timerfd`
(the wake-up and timer primitives of epoll event loops such as mio/tokio), synchronous fault
signals delivered to user handlers (`SIGSEGV`, `SIGBUS`, `SIGILL`, `SIGFPE`, `SIGTRAP` with
Linux's `si_code`, `si_addr` and the trap registers, so Rust's stack-overflow guard, JITs and
emulators work), and a read-only hardware inventory in `/sys` with a real `/proc/cpuinfo` (CPUID
identity and flags, CPU topology and caches, PCI ids, NVMe, DRM, network and input devices).
v3.4.1 loads programs on demand: a binary of up to 1 GiB (the limit was 64 MiB) is measured whole
at `execve` and then paged in as it runs, each 64 KiB checked against its measurement, so a
large static program holds only the pages it touches; read-only file mappings are paged in the
same way, and a running program's file is protected as on Linux (`ETXTBSY`, unlinked or
replaced files keep their mapped contents). v3.4.2 makes `epoll` behave as event loops such as
mio and tokio expect: `EPOLL_CTL_ADD` / `MOD` from another thread wakes a blocked `epoll_wait`,
`EPOLLET` reports each new edge once (an idle loop sleeps instead of spinning), and interest goes
away with the watched file's last close; small programs are also loaded from the bytes `execve`
already read. v4.0.0 is the Aetherion release: the kernel crates take their Nine-Choir names
(`seraph-*`, `cherub-*`, `ophanim-*`, `dominion-*`, `virtue-*`, `power-*`, united by
`aetherion-kernel`), the Ring-3 devices are `/dev/aetherion-*`, and the on-disk, signing, Wasm
and CPUID identifiers carry the new names, so AetherionFS volumes, quotes and shim bundles from
earlier versions are not compatible. v4.0.1 fixes USB mice that send report-protocol reports
(gaming and wireless mice, often with a leading report ID and 12- or 16-bit axes): a mouse is now
read through its HID report descriptor, and only one without a usable descriptor falls back to the
boot layout. v4.1.0 hardens the kernel for bare metal: the Realtek RTL8125D comes up from
whatever state the firmware left it in (ASPM off, AMD-Vi DMA aliases), AMD-Vi interrupt remapping
aborts every interrupt a device has not been given, VT-d invalidates through its queue, freed RAM
is always scrubbed and secrets are wiped when dropped, Ring 3 returns only through checked paths
(UMIP on, the top user page reserved), kernel stack depth is bounded at build time, the boot
stick is found by its GPT GUIDs and keeps a flight recorder in its `SOVLOGS` record files, AF_UNIX
sockets pass sockets, `FUTEX_WAKE_OP` works, real musl dynamic programs run through ld-musl, and
release builds are reproducible with a published PCR 8 (`cargo xtask repro`,
`docs/reproducible-builds.md`). v4.2.0 brings the Linux ABI that a modern command-line program and
its installer need: `AF_INET` sockets (loopback in the kernel, the rest through one registered
Ring-3 network provider on `/dev/aetherion-inet`), asynchronous signals with handlers, `EINTR` and
`SA_RESTART`, symbolic links, POSIX and OFD record locks (SQLite's WAL locking), Landlock ABI 3 over
directory-scoped volume capabilities, `/dev/kmsg` and `syslog`, the console's cursor, edit and
function key sequences, and the memory and I/O calls runtimes probe (`madvise`/`mincore`, MDWE,
`membarrier`, `preadv2`/`pwritev2`, `utimensat` with real mtimes, `close_range`, `epoll_pwait2`,
`sendmmsg`/`recvmmsg`). The boot stick gains a persistent `/data` volume on its own `SOVDATA`
partition, optionally encrypted at rest (ChaCha20 with keyed-BLAKE3 MACs, an Argon2id-wrapped key)
and unlocked through `/dev/aetherion-data`. v4.2.1 rounds that ABI out: `mremap` moves and grows
mappings (`MREMAP_MAYMOVE`, `MREMAP_FIXED`) carrying their pages, `MAP_SHARED | MAP_ANONYMOUS`
memory is shared with `fork` children, shared futexes meet across processes by the memory they lie
in (at any address), `prctl(PR_SET_NO_NEW_PRIVS)` answers as on Linux so Landlock users can confine
themselves, `/sys/bus/usb/devices` follows the xHCI enumeration live (hubs, interfaces, hot plug),
and a futex table no longer keeps a heap block after its last queue goes. v4.2.2 follows the
first validation of v4.2.1 on a Ryzen 7 9800X3D desktop: `waitid` reaps children as shells expect
(`P_PID`, `P_PGID`, `P_ALL`, `WNOHANG`, `WNOWAIT`, Linux's `siginfo_t` fields), and AetherionFS
has hard links (`link`, `linkat` with `AT_SYMLINK_FOLLOW` and `AT_EMPTY_PATH`, `st_nlink`), which
Wine prefixes and package installers create. v4.3.0 gives Wine 11.0's pure WoW64 mode what it
needs to run 32-bit Windows code in a 64-bit process: Linux's user selectors (`0x23` 32-bit code,
`0x2b` data, `0x33` 64-bit code), `int $0x80` with per-thread TLS slots (`set_thread_area`) and a
per-process LDT (`modify_ldt`, 32-bit data descriptors only), and 32-bit contexts that survive
signal delivery and `rt_sigreturn`; a compat-mode `SYSCALL` or `SYSENTER` arrives as a signal, never
as a system call. A process that holds capability kind 15 may opt out of user W^X on purpose
(`prctl(PR_AETHERION_WX)`), for private memory only; Ring-0 W^X is untouched. A process may now
hold 64 GiB of private memory (was 2 GiB), a kernel frame reserve keeps Ring 3 from starving the
kernel, and a fault that finds no memory ends in a Linux-style OOM kill (`docs/abi/aetherion-compat.md`).
v4.3.1 fixes what the first live boot of Wine 11.0's pure WoW64 mode on v4.3.0 found: a file that is
open and unlinked (wineserver's sections) now lives until its last descriptor and mapping close
(`st_nlink` 0), `mmap(MAP_SHARED)` maps it through the descriptor's own file rather than its old
path (so a new file at that path is never mapped by mistake), and passing its descriptor over
`SCM_RIGHTS` maps the same pages in another process; `statfs` / `fstatfs` report each volume's real
blocks and free blocks; and `/proc/self`, `/proc/<pid>/exe` and `cwd` are symbolic links, so
`realpath("/proc/self/exe")` names the program. What exists today:

| Area | What's there |
|------|--------------|
| Core | UEFI + Limine boot, 4/5-level paging with W^X by construction, x2APIC SMP, per-CPU scheduler with EDF urgency and gaming-core reservations, Ring 3 via SYSCALL/SYSRET |
| Isolation | Object capabilities with cascading revocation, agents with budgets, IOMMU (Intel VT-d and AMD-Vi) default deny |
| IPC | Zero-copy SPSC/MPSC rings, a typed intent bus with schemas and audit |
| Storage | Multi-queue NVMe driver, AetherionFS (copy-on-write BLAKE3 Merkle tree, O(1) snapshots, rollback, optional encryption at rest), USB mass storage with a persistent `/data` on the boot stick |
| Graphics and AI | VirtIO-GPU with a DRM/KMS core and `/dev/dri`, a tiered KV-cache pool (VRAM, DDR, NVMe), a deadline accelerator scheduler (simulated NPU + CPU int8) |
| Compatibility | Linux x86-64 personality (~145 syscalls, 32-bit WoW64 segments and `int $0x80`, a capability-gated W^X opt-in, pseudo-terminals, file modes, symbolic links, record locks, asynchronous and fault signals, eventfd/timerfd, AF_UNIX and AF_INET sockets, Landlock, `/dev/kmsg`, `/sys` inventory), `/dev/aetherion-bus` intents and per-process capability scopes, `/dev/ntsync`, Syscall User Dispatch, native Win32 hot paths, "soft-start" Wasm shims for missing Win32 symbols with checkpoint/rollback |
| Trust | Post-quantum crypto (ML-KEM-768, ML-DSA-65), measured boot, signed quotes, sealed Ring-3 enclaves, signed HID input provenance |
| Extensibility | Fuel-metered Wasm extensions in Ring 0 (no JIT), live process checkpoints with tamper detection |
| Virtualization and network | A Type-1 hypervisor (AMD-V with nested paging, plus an emulated vCPU) with IOMMU-confined passthrough; an IOMMU-confined VirtIO-Net driver with a zero-copy streaming mesh, raw-frame lanes for a Ring-3 network stack, and a Ring-0 telemetry blackhole |

### Verification

Every change must pass:

- **784 host unit tests** (`cargo xtask test`), including OpenSSL 3.5 interoperability vectors for
  ML-KEM and ML-DSA and RFC vectors for ChaCha20, BLAKE2b and Argon2id.
- **63/63 QEMU boot self-tests** (`cargo xtask selftest`), each booting the real kernel, under
  both Intel VT-d and AMD-Vi where the feature touches DMA. The subsystem self-tests repeat their
  workload (most of them three times) and require **zero leaks** between runs: frames, page tables, heap blocks,
  capabilities, threads, rings, IOMMU mappings and budgets must all return to the same counts.
- `cargo xtask check-unsafe` (the framekernel guardrails), `cargo fmt`, and clippy with no
  warnings across the workspace, every self-test configuration and the host tests.

### Current scope and known limits

Aetherion is a research-grade kernel. Please read this list before building on it.

- **Mostly emulation.** Everything is verified in QEMU (q35 + OVMF). Real UEFI hardware bring-up
  has started (an AMD AM5 desktop booted from a USB stick), but it is one machine; other boards
  and Intel platforms are untested.
- **Virtualization:** real hardware virtualization is AMD-V only. Intel VT-x is detected and its
  structures are modelled and tested, but VMX is never entered: Intel hosts run guests on the
  deterministic emulated vCPU. Guests are a 32-bit protected-mode subset; there are no full OS
  guests yet.
- **No TPM in testing:** `swtpm` is not part of the test setup, so self-tests use the software
  PCR bank and a per-boot machine key. The TPM 2.0 driver is tested against a simulated TPM only.
- **Linux personality:** dynamic programs are tested with Aetherion's own minimal interpreter, not
  yet with real `ld-musl`. Signal handlers run only for Syscall User Dispatch `SIGSYS` and the
  synchronous fault signals; signals sent with `kill` take their default action (no asynchronous
  handlers, no job control). `/proc/cpuinfo` omits the AVX family and XSAVE: Ring 3 has
  FXSAVE state only. Programs (up to 1 GiB) and read-only file mappings are paged in on demand,
  but each process fills its own copy of the pages it touches: there is no page cache shared
  between processes yet.
- **Win32:** native fast paths for a set of NT primitives, not a complete Windows environment.
- **Devices:** VirtIO-GPU or the UEFI framebuffer for graphics (no drivers for real GPUs yet),
  VirtIO-Net and the Realtek RTL8125 for networking, NVMe only for storage, the NPU is simulated. USB reads HID keyboards and mice on root ports and behind USB 2.0
  hubs; USB3 hubs are listed only (devices on their USB2 half work), and there is no USB mass
  storage yet. QEMU's hub is full speed only, so the high-speed hub paths are host-tested only.
  No interrupt remapping yet (MSIs pass through untranslated).
- **Network:** a UDP streaming mesh, not a general TCP/IP stack. Mesh lanes serve kernel clients
  and Ring 3 (`/dev/aetherion-net`), one receiving stream per NIC, and sessions without a
  pre-shared key are encrypted but not authenticated (an active man-in-the-middle is possible).

Next on the roadmap: USB mass storage, and drivers for real GPUs.

## Quickstart

### Prerequisites

Developed on Ubuntu 26.04 under WSL2. Any recent x86-64 Linux should work.

- **Rust via [rustup](https://rustup.rs).** The toolchain is pinned in `rust-toolchain.toml`
  (`nightly-2026-12-10`, with `rust-src`, `llvm-tools`, `rustfmt`, `clippy` and the
  `x86_64-unknown-none` + `x86_64-unknown-linux-musl` targets); rustup installs it automatically
  on the first `cargo` command.
- **QEMU, OVMF, xorriso and git:**
  ```sh
  sudo apt install qemu-system-x86 ovmf xorriso git
  ```
  OVMF is expected at `/usr/share/OVMF/OVMF_{CODE,VARS}_4M.fd` (override with `OVMF_CODE` /
  `OVMF_VARS`).
- **Limine** (fetched, not vendored):
  ```sh
  cargo xtask fetch-limine
  ```
- **Optional: KVM.** Without access to `/dev/kvm`, xtask falls back to TCG (slower). To enable it:
  `sudo usermod -aG kvm $USER`, then log in again (on WSL2: `wsl --shutdown`).
- Building the Linux test userland (`run --linux`, most self-tests) fetches the `drm` crate for
  `user/linux-test` from crates.io. The kernel itself needs no network.

### Build and run

```sh
cargo xtask run                     # build the ISO and boot it in QEMU with a display
cargo xtask run --headless          # serial console on stdio only
cargo xtask run --headless --linux  # + an NVMe disk with a fresh Linux userland: boots /sbin/init
cargo xtask test                    # host unit tests
cargo xtask selftest                # every QEMU boot self-test (--list shows the cases)
cargo xtask selftest mesh hv        # selected self-tests
cargo xtask check-unsafe            # framekernel unsafe-code guardrails only
cargo xtask repro                   # two release builds at different paths must be byte-identical;
                                    # writes the digests and the PCR 8 value to publish
```

A successful boot prints its version and commit (`aetherion   v4.3.1 (<commit>)`) under the banner
and ends with `Aetherion Framekernel: Boot complete. Halting BSP.` Other
`run` options: `--release`, `--no-kvm`, `--memory 4G`, `--smp 4`, `--no-la57`, and
`-- <qemu args>` to pass arguments straight to QEMU. `cargo xtask help` lists everything.

## Documentation

- [ARCHITECTURE.md](ARCHITECTURE.md): the layers, every crate, and the safety and lock-ordering
  invariants.
- [CONTRIBUTING.md](CONTRIBUTING.md): how to contribute, the unsafe rule, and the checks to run
  before a pull request.
- [SECURITY.md](SECURITY.md): the trusted computing base, security guarantees, and how to report
  a vulnerability privately.
- [LICENSING.md](LICENSING.md): the license split and the boundary exception.
- [docs/reproducible-builds.md](docs/reproducible-builds.md): reproducible builds, `cargo xtask
  repro`, and how a verifier computes the expected PCR 8.
- [docs/design/kaslr-pcr8.md](docs/design/kaslr-pcr8.md): how KASLR could coexist with a
  publishable PCR 8 (proposal), and the kernel-pointer audit.
- [CLAUDE.md](CLAUDE.md): the complete, binding engineering rules (the source of truth for the
  documents above).

## License

Copyright (C) 2026 Bobby "Zero" Spicer and The Aetherion Project Developers.

The Aetherion kernel is licensed under **GPL-2.0-only** ([`LICENSE`](LICENSE), the verbatim GPL-2.0
text) with the **Syscall, User-Space & Firmware Boundary Exception** set out in
[LICENSING.md](LICENSING.md): programs, games, user-space drivers and device firmware that use Aetherion
through its system calls, `/dev` nodes, rings or bus intents, and sandboxed Wasm extensions and
shims that use only its Wasm host-call ABI, are not derived works and can be licensed however
their authors choose. User-space SDK material under `user/` and the
`cherub-crypto` / `ophanim-attest` libraries (so quote verifiers and anti-cheat clients can link
them freely) are **MIT OR Apache-2.0** (`LICENSE-MIT` / `LICENSE-APACHE` in those directories). See
[LICENSING.md](LICENSING.md) for the exception's full text, the plain-language summary and
third-party notices.
