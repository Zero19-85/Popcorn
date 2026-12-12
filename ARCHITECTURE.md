# Popcorn architecture

This is a map of the kernel: its layers, every crate, how the big subsystems fit together, and
the invariants that keep it sound. [`CLAUDE.md`](CLAUDE.md) is the complete, binding rulebook;
this document summarizes it. Where they differ, `CLAUDE.md` wins.

## The framekernel idea

A monolithic kernel runs everything in one address space for speed; a microkernel splits it into
processes for isolation. Popcorn keeps the single address space and gets its isolation from the
**language** instead:

```
 Ring 3   ┌──────────────────────────────────────────────────────────────────────┐
          │ Linux binaries (static musl) · Windows programs on the personality   │
          │ games, anti-cheat clients, tools · sealed enclaves                   │
          └───────── syscalls · /dev nodes · popcorn-ring lanes · bus intents ───┘
 Ring 0   ┌──────────────────────────────────────────────────────────────────────┐
          │ popcorn-kernel: boot, services (agents + threads), selftests         │
          ├──────────────────────────────────────────────────────────────────────┤
          │ Safe crates, all #![forbid(unsafe_code)]                             │
          │  personalities · services · drivers · filesystems · crypto · policy  │
          ├──────────────────────────────────────────────────────────────────────┤
          │ popcorn-frame: the ONLY unsafe code (the trusted computing base)     │
          │  paging · heap arena · traps/IRQs · SMP · Ring-3 entry · IOMMU · PCI │
          │  MMIO · DMA · shared memory · context switch · SVM · VirtIO windows  │
          └──────────────────────────────────────────────────────────────────────┘
 Hardware   x86-64-v3 CPU · x2APIC · VT-d / AMD-Vi · PCIe (NVMe, VirtIO) · TPM 2.0
```

- **`popcorn-frame` is the only crate allowed to contain `unsafe`.** It exports only safe and
  sound APIs: no caller can cause undefined behaviour, whatever arguments it passes. It provides
  mechanism (map this owned frame, attach this device to this domain); policy lives in the safe
  crates.
- **Every other crate** has `#![forbid(unsafe_code)]` and inherits the workspace lints.
  `cargo xtask check-unsafe` enforces this on every build.
- **Frame validates, policy decides.** The frame keeps the ground truth (one state byte per
  physical frame, two bits per heap granule, IOMMU tables) and checks every request; allocation
  policy, scheduling and access decisions are made in safe crates and never affect soundness.
- **Hardware-independent logic is host-testable.** Crates are `no_std` and compile for the host
  under `cfg(test)`, so drivers run against simulated devices (NVMe controller, VirtIO-GPU,
  VirtIO-Net + IOMMU model, TPM) in `cargo xtask test`.
- **Zero external dependencies** in the kernel workspace.

## Crates

### The trusted computing base

| Crate | Role |
|-------|------|
| `popcorn-frame` | Limine entry, GDT/TSS/IST, IDT and trap dispatch, x2APIC, SMP and TLB shootdowns, ACPI table copies, MMIO claims, PCI ECAM and MSI/MSI-X, the IOMMU engines (VT-d, AMD-Vi), frame ownership, 4/5-level paging, heap arena + `GlobalAlloc`, context switch, Ring-3 entry/exit, signal frames + Syscall User Dispatch, shared memory, user address spaces, VirtIO PCI windows, AMD-V (`svm`) and VT-x structures (`vmx`), TPM window and measurement reads |

### Foundations (Phases 1–3)

| Crate | Role |
|-------|------|
| `popcorn-hal` | Framebuffer console + font, ACPI parsers, CPUID topology and cache domains, timer calibration, PCI enumeration, the monotonic TSC `Stamper` and simulated HID |
| `popcorn-mm` | Memory-map validation, lock-free bitmap frame allocator (4K/2M/1G), heap policy (slabs + page runs) |
| `popcorn-iommu` | DMA firewall policy: IOVA allocator, `DmaSpace`, fault decoding |
| `popcorn-cap` | Generation-tagged capabilities, attenuating derivation, cascading revocation |
| `popcorn-agent` | Agents, processes, threads, budgets, hash-chained audit log, the registry, the scheduler (per-CPU queues, EDF urgency, gaming-core reservations), sleeping mutex, NT sync objects |
| `popcorn-ring` | Zero-copy SPSC/MPSC rings over shared memory and io_uring-style `IoRing`s as capability objects |
| `popcorn-bus` | Typed intent bus: dotted schemas, namespaces, validated wire format, audit |
| `popcorn-console` | Lock-free crash ring buffer and drain pipe |
| `popcorn-nvme` | NVMe driver: admin + per-CPU I/O queues, PRP lists, zero-copy direct regions |
| `popcorn-fs` | PopcornFS: copy-on-write BLAKE3 Merkle B+tree, dedup, A/B superblocks, O(1) snapshots and rollback, MAC'd xattrs |
| `popcorn-linux-abi` | The Linux x86-64 personality: ELF loader, VMAs, processes, threads, fds, pipes, epoll, futexes, `/proc`, `/sys`, `/dev`, ~130 syscalls |

### Phase 4: graphics, AI, Windows primitives, trust

| Crate | Role |
|-------|------|
| `popcorn-gpu` | VirtIO-GPU driver and the device-agnostic DRM/KMS core behind `/dev/dri` |
| `popcorn-npu` | Unified accelerator scheduler: exact EDF admission per device, cheapest feasible placement, simulated NPU + CPU int8 engine |
| `popcorn-kv` | KV-cache page pool over hot (GPU window), warm (DDR) and cold (NVMe) tiers, keyed BLAKE3 per cold page |
| `popcorn-crypto` | BLAKE3, SHA-3/SHAKE, SHA-256, ML-KEM-768 (FIPS 203), ML-DSA-65 (FIPS 204), entropy pool and DRBG, constant-time helpers |
| `popcorn-attest` | Software PCR bank + measurement log, ML-DSA-signed quotes, signed HID input batches, TPM 2.0 driver, sealed sessions |

The Phase 4.2 Windows primitives (`/dev/ntsync`, Syscall User Dispatch, fast FS/GS, NVMe and
GPU bypass lanes) live in `popcorn-agent`, `popcorn-frame` and `popcorn-linux-abi`.

### Phase 5: extensions, checkpoints, Win32, virtualization, network

| Crate | Role |
|-------|------|
| `popcorn-ext` | Wasm extensions in Ring 0: verifier, fuel-metered interpreter (no JIT), host imports re-authorized per call, filter/observe hooks |
| `popcorn-snap` | Process checkpoints: context images, private pages, handles, a PopcornFS scope; keyed BLAKE3 seal and verify |
| `popcorn-win32-rs` | Clean-room Win32/NT hot paths: handles as capabilities, NT sync, QPC, W^X virtual memory, files, DXGI over GPU lanes, structured missing symbols |
| `popcorn-adapt` | "Soft-start": checkpoint, trial a Wasm shim for a missing symbol in a sandbox, promote or roll back; anonymous signed bundles |
| `popcorn-hv` | Type-1 hypervisor: guest memory (never rwx), an x86 subset interpreter used as both emulated vCPU and exit decoder, VM lifecycle, VFIO-style passthrough |
| `popcorn-net-mesh` | IOMMU-confined VirtIO-Net driver, UDP framing, telemetry blackhole policy, ML-KEM stream sessions, zero-copy lanes |

### The kernel and tools

| Crate | Role |
|-------|------|
| `popcorn-kernel` | `kmain`, platform bring-up, and one module per service (`storage`, `gpu`, `kv`, `accel`, `linux`, `attest`, `ext`, `snap`, `adapt`, `hv`, `net`), each owning its lock, agent, intents and thread; the boot self-tests |
| `xtask` | Host build runner: guardrails, ELF checks, ISO, QEMU, disk images, self-tests |
| `user/linux-test`, `user/nt-test` | Ring-3 test programs (not workspace members), built for `x86_64-unknown-linux-musl` |

## Boot

Limine (UEFI only, 64-bit only) enters the frame's `_start`, which loads its own GDT, IDT and
stacks before anything can fault. `kmain` then brings up, in order: memory (mm, kernel page
tables, heap), the `init` agent, the platform (ACPI, IOMMU default deny, PCI with bus mastering
off, x2APIC, timers, application processors), Ring 3 on every CPU, IPC (rings, the intent bus,
root namespaces), attestation (TPM probe, entropy, machine key, measurements), storage (NVMe,
PopcornFS), the GPU, the KV and accelerator services, the Linux personality, extensions,
checkpoints, soft-start, the hypervisor and the network mesh. Each service is an **agent** (a
child of `init`) that serves typed intents in its own bus namespace from its own kernel thread;
`init` holds the original capability for each service object and delegates attenuated copies.
Boot prints `Popcorn Framekernel: Ring 0 Online`, then the version line `popcorn     v<version>
(<commit>)`, and ends with `Popcorn Framekernel: Boot complete. Halting BSP.`

## How the subsystems fit together

```
             Ring-3 program (Linux ELF, or a Windows program on the personality)
                 │ syscalls       │ /dev/dri, /dev/ntsync,          │ WIN32_IMPORT / WIN32_CALL
                 │                │ /dev/nvme-lane, attest          │
                 ▼                ▼                                 ▼
          popcorn-linux-abi ─────────────────────────────▶ popcorn-win32-rs
          (processes, VM, fds,     lanes (popcorn-ring)      (handles = capabilities,
           jobs, signals, snap)    ─▶ NVMe / GPU             NT sync, files, DXGI)
                 │                                                  │ missing symbol
                 │                                                  ▼
                 │                                           popcorn-adapt ──▶ popcorn-snap
                 │                                           (Wasm shim trial)  (checkpoint,
                 │                                                  │            rewind)
                 ▼                                                  ▼
   popcorn-fs ◀─ storage (NVMe)     popcorn-gpu (KMS) ◀── popcorn-kv ◀── popcorn-npu
                                                 (VRAM ▸ DDR ▸ NVMe tiers)  (EDF jobs)

   popcorn-attest: measured boot, quotes, sealed enclaves, signed HID ◀── popcorn-crypto
   popcorn-hv:   VMs over SVM or the emulated vCPU, devices passed through in their own domain
   popcorn-net-mesh: NIC ─▶ RX area ─▶ lane (zero-copy) · lane ─▶ policy + Wasm hook ─▶ TX DMA
   popcorn-ext:  Wasm filter/observe hooks used by the mesh and others

   Everything above: capabilities (popcorn-cap) · agents, budgets, audit (popcorn-agent)
                     intents (popcorn-bus) · hardware only through popcorn-frame
```

- **`popcorn-linux-abi`** is the Linux personality. It keeps bookkeeping under one spinlock
  (`LINUX`) and turns slow work into **jobs** that run after the lock drops, then replays the
  syscall. It hosts `/dev/dri`, `/dev/ntsync`, bypass lanes, `/dev/popcorn-attest` and the
  checkpoint hooks.
- **`popcorn-win32-rs`** gives Windows programs native fast paths through two extra syscalls.
  Every handle is a capability derived from the process's NT-sync, volume or GPU capability, so
  revoking the parent disables all of them. An unknown symbol becomes a structured event.
- **`popcorn-adapt`** turns that event into a soft-start case: checkpoint the process (through
  `popcorn-snap`, including a PopcornFS snapshot of its working directory), trial a fuel-metered
  Wasm shim in a sandbox, then promote it or rewind the process and its files.
- **`popcorn-kv`** keeps AI KV caches in GPU memory while nothing else needs it, and moves them to
  DDR or NVMe (verified on the way back) when a game becomes DRM master; the scheduler reserves
  whole cores of one L3 domain for that foreground game.
- **`popcorn-attest`** measures the boot into PCRs, signs quotes with an ML-DSA-65 key, seals
  Ring-3 enclaves that no other address space can inspect, and signs HID input batches so input
  provenance can be verified.
- **`popcorn-hv`** runs guests on AMD-V with nested paging or on the emulated vCPU. Every exit is
  decoded and checked against what the hardware reported; passthrough devices get their own
  IOMMU domain that maps only the guest's RAM.
- **`popcorn-net-mesh`** attaches each VirtIO-Net NIC behind its own IOMMU domain. Received frames
  stay where the device wrote them and are handed to the stream's lane; transmitted frames are
  copied once and judged by the blackhole policy and the Wasm filter hook before any DMA.

## Safety invariants (summary)

- **W^X by construction:** page-table flags have no RWX constructor; the kernel image is mapped
  text r-x, rodata r--, data rw- NX; user mappings, DRM buffers, lanes, guest memory and Wasm are
  never writable and executable at once. No JIT anywhere.
- **Owned memory only:** RAM is reached through unforgeable `PhysFrame`s and copied in and out
  (never handed out as references), so double mappings cannot create undefined behaviour. Device
  memory is reached only through bounds-checked MMIO claims.
- **DMA default deny:** bus mastering is off at boot and can only be switched on for a device an
  enforcing IOMMU guards. Drivers attach a fresh domain *before* bus mastering and tear down in
  reverse; a page leaves a domain only after the IOTLB invalidation completed.
- **Control flow:** trap handlers see the trap frame read-only; only the frame's signal, context
  image and Ring-3 entry code can set a user RIP, and they validate it.
- **Capabilities and audit:** every intent and device operation checks a capability; derived
  capabilities can never gain rights; revoking a parent revokes every descendant and the owning
  service sweeps the objects behind them. Refusals and decisions are audited in the caller's
  hash-chained log.
- **Integrity:** PopcornFS verifies every block against its parent's digest; KV cold pages,
  checkpoints and HID batches carry keyed BLAKE3 or ML-DSA signatures and are verified before
  use. A mismatch is an error, never silently accepted data.

## Lock ordering (summary)

- **Sleeping mutexes** (may block, interrupts on): `KV`, `ACCEL`, `STORAGE`, `GPU`, `ATTEST`,
  `EXT`, `SNAP`, `ADAPT`, `HV`, `NET`. They are never taken under a spinlock or from interrupt
  context, never held with `LINUX`, and never held two at a time, with one exception: `KV` may
  take `GPU` *or* `STORAGE` (never both) for one device call.
- Services that must call another service drop their own mutex first: `extd` between fuel
  slices, `adaptd` before calling the personality or `snap`, `hvd` on every guest yield, and
  `netd` around the Wasm filter hook (`EXT`).
- **Spinlocks** (IRQ-safe, short): `LINUX` before the agent registry before `SCHED`; `STORAGE`
  before `RINGS` / `BUS` before the registry. `SCHED` is a leaf. Every sleeping mutex comes before
  the registry, `BUS`, `RINGS` and `SCHED`.
- **Inside the frame:** a process's `regions` lock before the paging `VM` lock, the heap lock
  before `VM`, and never allocate, free or drop shared memory while holding `VM`.

See `CLAUDE.md` for the full rules, including per-lane locks, the personality's job protocol and
the exact order of every boot step.
