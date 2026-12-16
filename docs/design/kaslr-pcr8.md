# Design note: KASLR and a reproducible PCR 8

Status: **proposal, not implemented.** Today the kernel is linked and loaded at a fixed address
(`0xffffffff80000000`, `relocation-model=static`; CLAUDE.md rule 3: xtask rejects anything else).
This note describes how a randomized kernel placement could coexist with the reproducible,
publishable PCR 8 value that `cargo xtask repro` produces (see
[reproducible-builds.md](../reproducible-builds.md)). It ends with the results of the
kernel-pointer audit, which KASLR depends on.

## The conflict

PCR 8 measures the kernel image as loaded: `SHA-256(__text_start..__rodata_end)` in a template
(`ophanim_attest::pcr::kernel_pcr`). With a fixed load address, the loaded bytes are the ELF's
`PT_LOAD` bytes, so a verifier can compute PCR 8 from a release build.

KASLR means a position-independent kernel. The bootloader picks a slide and applies the
`R_X86_64_RELATIVE` relocations: every 8-byte slot holding an absolute kernel address (vtables, fn
pointer tables, the GOT, `&'static` data in rodata) gets `link value + slide`. The measured bytes
then depend on the slide, so PCR 8 changes on every boot and nobody can publish its value.

PCR 8 must stay a function of the **build alone**, while the measurement still binds **exactly the
bytes that run**.

## Options

**A. Measure the relocation-normalized image (recommended).** The kernel hashes its loaded
text+rodata, but at each relocation slot inside the range it hashes `loaded value - slide`
instead of the loaded value. Linking with `--apply-dynamic-relocs` writes the link-time value
into each slot of the file. That makes the normalized image equal to the ELF's `PT_LOAD` bytes,
which is what `xtask` already reads. So PCR 8 keeps its definition, its event description and its
published value, and verifiers change nothing.

**B. Measure the kernel file.** Limine hands over the kernel file (`boot::BootMedium` already uses
the Executable File request). Hash the file, and separately check that the loaded image equals the
file's segments relocated by the slide (refuse to boot, or record a PCR 10 invariant, if not). This
is just as strong, but it changes PCR 8's definition: the file includes DWARF and symbols, so any
change to the debug information moves PCR 8. It also needs the whole file mapped and compared.

**C. Measure the slid image, and the slide.** Rejected. The log must be replayable, so it would
have to carry the slide, and the log reaches Ring 3 with every quote (`/dev/aetherion-attest`).
Even without the log, PCR 8 would take one of a few thousand values per build, and brute-forcing
those reveals the slide. Its values could not be published either.

**D. Randomize only kernel data, not the image.** Aetherion builds its own kernel half
(`init_kernel_space`), so it can place the dynamic window (slot 448), the heap (449), thread
stacks (450) and the offsets inside them at random without touching any measured byte. This
needs no build change, no loader support and no change to measured boot. It is a sensible first
step on its own, and it complements A.

## Option A in detail

Build:
- `relocation-model=pie` (the default for `x86_64-unknown-none` is static-PIE with
  `code-model=kernel`; Aetherion overrides it today), linked `-pie` with
  `--apply-dynamic-relocs` and `-z text` (no text relocations).
- `.rela.dyn` (and `.dynamic`) placed **inside** `__text_end..__rodata_end`. The relocation table
  is then itself measured: a loader cannot add slots to hide a patch.
- `xtask verify_elf` changes from "entry in the top 2 GiB" to "`ET_DYN`, linked at
  `0xffffffff80000000`, only `R_X86_64_RELATIVE` relocations, every target inside the image, the
  table sorted by offset". `check_selftest`'s PCR 8 comparison and `repro` keep working unchanged.
- A rule change in CLAUDE.md rule 3. It is an explicit design decision.

Boot (frame, mechanism only):
- Limine applies the relocations and picks the slide (its `kaslr` option applies to relocatable
  executables). The frame derives `slide = actual __text_start - linked __text_start`. The
  linked value is a constant baked into rodata, read before relocation could change it. The frame
  checks the slide: page-aligned, the whole image inside the top 2 GiB `code-model=kernel` needs,
  and in agreement with Limine's Executable Address response.
- A new read-only view, `paging::kernel_relocations() -> &'static [Rela]` (the `.rela.dyn` range,
  inside the r-- rodata mapping, so it is listed in the frame reference allowlist as RAM), next to
  `kernel_image()`.
- No other frame code needs the slide. Every kernel mapping is already built from linker symbols
  and the Executable Address response, never from the link constant. The places that do assume the
  link address are xtask's `verify_elf`, `stack-check`'s symbol reading (static, unaffected) and
  the crash-dump symbolization below.

Measurement (safe code, `attest::init`):
- Stream the image page by page through one 4 KiB buffer: copy the page, subtract the slide at each
  relocation slot that falls in it (the sorted table is walked once), then feed the page to
  SHA-256. A slot that straddles a page boundary is handled by carrying 8 bytes over. A relocation
  that is not `RELATIVE`, or whose slot lies outside the image, refuses to boot before
  anything is measured.
- The slide itself is never logged, quoted or measured.

**Why this still binds the running bytes.** Every byte outside a relocation slot is measured as it
is. A slot is measured as `loaded - slide`, and the digest matches only if
`loaded = link value + slide`, i.e. the correct relocation. The set of slots comes from
`.rela.dyn`, which is itself in the measured range. So the measured digest and the slide together
determine the loaded image exactly. What the measurement does not prove is that the slide was
random. A hostile loader can choose it, but such a loader is outside the trust boundary of every
measured-boot design.

Tests (when it lands): a self-test case boots the same release image twice and requires two
different slides, the same PCR 8 both times, and that value equal to xtask's from the ELF, which
the existing `check_selftest` comparison already does. Host tests cover the normalizer: slots
across page boundaries, an unsorted table, a slot outside the image, a non-`RELATIVE` type.

## What KASLR is worth here

KASLR is defence in depth, not a boundary. Two things limit it on Aetherion:

- **No kernel/user page-table split.** Every process root carries the kernel half (supervisor-only),
  so prefetch and TLB timing attacks (Gruss et al. 2016; EntryBleed, CVE-2022-4543; the AMD
  prefetch side channel) can find the image from Ring 3. Moving the kernel half out of user roots
  costs a CR3 switch per entry, and the design would have to weigh that against the gaming
  workloads first.
- **Entropy.** `code-model=kernel` confines the image to the top 2 GiB. With 2 MiB alignment that
  is about 10 bits. Option D's data regions have much more room (whole 512 GiB slots).

The boundaries that matter are the ones already enforced: unsafe confined to `seraph-frame`, W^X
by construction, SMEP/SMAP/UMIP/NX, IOMMU default deny, and capabilities. KASLR only raises the
cost of an exploit that already has a memory-corruption primitive.

## Kernel-pointer audit (v4.1)

KASLR is worthless if a kernel address reaches a place the attacker can read. The audit covered
every Ring-3-visible surface, the logs, and the CPU itself.

| Surface | Result |
|---|---|
| `/proc` (`cpuinfo`, `meminfo`, `stat`, `uptime`, `loadavg`, `version`, `mounts`, `filesystems`; per-pid `cmdline`, `comm`, `maps`, `stat`, `status`, `fd/*`, `exe`, `cwd`) | No kernel address. `/proc/<pid>/stat` reports `startcode`, `endcode`, `startstack`, `kstkesp`, `kstkeip` and `wchan` as 0. `maps` lists the process's own VMAs. `fd` links are paths, `pipe:[n]`, `anon_inode:[...]` and `memfd:` names, with counters for ids. `status`'s `Agent:` is an agent id. |
| `/sys` (cpu topology and caches, PCI functions, NVMe, DRM, net, input) | No kernel address. PCI nodes have ids, class and revision, and no `resource` (BAR) files. The NVMe serial is gated to writers. |
| dmesg / logs | No Ring-3 path to the kernel log: there is no `syslog(2)`, `/dev/kmsg` or `/proc/kmsg`; `/dev/console` reads keyboard input; `/dev/aetherion-logs` holds only what Ring 3 wrote. The console (serial + screen) printed three kernel addresses, the HHDM offset and the GDT and IDT bases: **removed** in v4.1. Device MMIO and physical RAM addresses stay on the console (physical layout, not the image). Trap and panic dumps still print raw registers, which crash triage needs: with KASLR they should print the slide once, as Linux's `Kernel Offset:` line does. |
| `/dev/aetherion-bus` | Kernel intents answer `i64` values (milliseconds since boot, liveness). Events carry agent ids and intent names. `PR_AETHERION_CAPS LIST` returns capability handles (`slot << 32 \| generation`), which are names, not pointers. |
| `/dev/dri` | `MAP_DUMB` offsets are `buffer id * stride` (fake offsets). Every other ioctl reply holds object ids. Dumb buffers are zeroed shared memory. |
| Lanes (`/dev/nvme-lane`, GPU, `/dev/aetherion-net`) | SQEs and CQEs carry slot indices and data-area offsets, never IOVAs or physical addresses. Receive slots are zeroed before every re-post. |
| `/dev/aetherion-attest`, quotes, measurement log | PCR values, digests, nonces, a boot id, the TSC, counts and invariant statements: no addresses. |
| `/dev/ntsync`, `/dev/input`, ptys, AF_UNIX, eventfd/timerfd, epoll, memfd | Object state and counters only. |
| Signal frames | `REG_CR2` is the user's own fault address. GPRs and the FXSAVE image belong to the user context (the kernel never runs x87/SSE). Every field is written explicitly. |
| auxv, initial stack | User addresses only (`AT_PHDR`, `AT_BASE`, `AT_ENTRY`), plus `AT_RANDOM` bytes. |
| CPU instructions | **`SGDT`/`SIDT` returned the per-CPU GDT and IDT addresses (kernel image addresses) to any Ring-3 program.** Fixed in v4.1: `CR4.UMIP` is set wherever CPUID offers it (Zen 2 and later, the 9800X3D included), so `SGDT`/`SIDT`/`SLDT`/`SMSW`/`STR` raise #GP in Ring 3 (SIGSEGV in the Linux personality), checked by the `user` self-test. `RDGSBASE`/`RDFSBASE` stay disabled (`CR4.FSGSBASE` off), `SWAPGS` is privileged, and `RDTSCP`/`RDPID` reveal only a CPU number. |

Follow-ups:
- **UMIP emulation for Windows programs (v4.2 queue).** Linux 5.10+ emulates `SGDT`/`SIDT`/`SMSW`
  for 64-bit processes with fixed dummy values, because Windows games under Wine (anti-VM and
  anti-debug checks) run them. Aetherion now delivers SIGSEGV instead. Emulating it means decoding
  the instruction's memory operand in the personality's fault path.
- **User-space ASLR.** User layouts are fixed (`DYN_BASE`, `INTERP_BASE`, `STACK_TOP`). This is
  separate from kernel pointers, but it belongs to the same hardening line.
- **Prefetch/TLB side channels.** See above. They are inherent while the kernel half is mapped in
  every root.
