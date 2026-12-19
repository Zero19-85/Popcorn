# Aetherion — 64-bit bare-metal Rust framekernel for custom operating systems

`#![no_std]`, target `x86_64-unknown-none`, hardware floor **x86-64-v3**.
Booted exclusively by **Limine (base revision 3) on UEFI**.

## Non-negotiable rules

### 1. Framekernel unsafe boundary
- **`seraph-frame` is the only crate permitted to contain `unsafe` code**: raw
  pointers, inline/naked asm, port I/O, MSRs, control registers, `link_section`,
  `no_mangle`/`export_name`, `UnsafeCell` + `unsafe impl Sync`, etc.
- **Every other crate** (`aetherion-kernel`, `seraph-hal`, `power-iommu`, `cherub-mm`, `cherub-cap`,
  `ophanim-agent`, `dominion-ring`, `dominion-bus`, `seraph-nvme`, `seraph-gpu`, `cherub-fs`,
  `virtue-linux`, `seraph-console`, `dominion-npu`, `dominion-kv`, `cherub-crypto`, `ophanim-attest`,
  `power-ext`, `ophanim-snap`, `virtue-win32`, `virtue-adapt`, `seraph-hv`, `power-net-mesh`,
  `seraph-usb`, `xtask`, and any new crate)
  MUST have:
  - `#![forbid(unsafe_code)]` at the top of its `lib.rs`/`main.rs`, and
  - `[lints] workspace = true` in its `Cargo.toml` (workspace lints forbid `unsafe_code`).
- Never weaken this: no `#[allow(unsafe_code)]`, no `allow_internal_unsafe`, no
  `asm!`/`global_asm!` outside the frame. Do not move code into the frame just
  to get `unsafe`; first try to express it safely.
- `seraph-frame` itself does **not** inherit workspace lints; it sets its own.
- User programs under `user/` (Linux binaries for the personality, outside the workspace) are
  safe Rust too: `#![forbid(unsafe_code)]` + `[lints.rust] unsafe_code = "forbid"`.
  **One documented exception:** `user/nt-test` (the Windows-primitives Ring-3 test: raw
  `SYSCALL`s outside an exclusion range, a SIGSYS handler that edits the `ucontext`, GS-relative
  TEB loads) has `unsafe_code = "deny"` crate-wide and `#![allow(unsafe_code)]` in
  `src/sys.rs` only, where every `unsafe` block carries a `// SAFETY:` comment
  (`clippy::undocumented_unsafe_blocks = deny`), with no `unsafe fn`/`unsafe trait`;
  `src/main.rs` is `#![deny(unsafe_code)]`. It is Ring-3 test code that the kernel already
  treats as hostile, not part of the TCB. Do not extend the exception to another file or crate.
- `cargo xtask check-unsafe` enforces these rules (and the frame's reference allowlist, rule 2)
  and runs on every `build`/`iso`/`run`.

### 2. Rules inside `seraph-frame`
- Every `unsafe` block has a `// SAFETY:` comment (`clippy::undocumented_unsafe_blocks = deny`).
- Every `unsafe fn` documents its contract under `# Safety`; prefer `pub(crate)` for them.
- Export **safe and sound** APIs only: no caller of a safe frame function may be able
  to cause UB, whatever arguments it passes. Bounds-check, validate, copy out.
- Keep primitives minimal. Policy (what to do when a check fails, what to
  print, etc.) belongs in the safe crates; the frame provides mechanism.
- Shared hardware memory is exposed as atomics (e.g. framebuffer = `&'static [AtomicU32]`),
  so safe code can use it lock-free without data races.
- **Reference allowlist (`xtask/src/frame_refs.rs`).** Every raw pointer -> reference site inside a
  frame `unsafe` block (`from_raw_parts[_mut]`, a raw `.as_ref()` / `.as_mut()`, `&*`, `&mut *`,
  `transmute`, `assume_init_ref/_mut`) is listed there by file and exact source line with the memory
  it views (`View`: atomic RAM, atomic framebuffer, RAM, an `UnsafeCell`, a fn pointer);
  `check-unsafe` fails on an unlisted or changed site and on a stale entry. **Never a reference over
  side-effecting reads:** a reference is `dereferenceable`, so the compiler may load through it
  speculatively (atomics too). `View` has no device-register kind, the device-register files
  (`MMIO_FILES`: mmio, apic, ioapic, hpet, pmtimer, port, pci, power, rtc, serial, tpm, virtio,
  iommu/) may hold no site at all (registers are reached by volatile copies only), and a site whose
  line or unsafe block names an `Atomic` type must be an atomic view of RAM or the framebuffer.
  Adding a site means reviewing it and listing it in the same change.
- **Stack bounds (`cargo xtask stack-check`).** No function frame over 16 KiB, and the static
  #DF / NMI / #MC path (CPU frame + stub + `common_entry` + `trap::dispatch` + the kernel's
  `trap::on_trap` policy) within the IST stack (`stack::IST_STACK_PAGES`). Large working sets go
  on the heap or are produced where they are used (`BootInfo` is filled in place in its static
  slot; ML-KEM's encryption derives t and e1 row by row). Indirect calls (beyond the reviewed
  `HINTS` in `xtask/src/stack.rs`) and recursion are reported as unbounded, not failed.
- `entry_point!` (which uses `allow_internal_unsafe`) is the one sanctioned way for
  the kernel to register its entry; do not add other `allow_internal_unsafe` macros
  without an explicit design decision.
- Trap handlers registered via `trap::set_handler` get the `TrapFrame` **read-only**.
  Never expose a safe way to modify the saved RIP/CS/RSP/SS/RFLAGS: that would let safe
  code redirect control flow. Frame code that must resume elsewhere does it in the frame.
- The `selftest` feature (deliberate faults, QEMU exit port) is for `cargo xtask selftest`
  only. Never enable it in a normal build.
- **Memory: frame validates, mm decides.** `frame::mem` keeps one state byte per 4 KiB
  frame (FREE/DIRTY/OWNED/PAGE_TABLE/RESERVED) and is the only ground truth for ownership.
  RAM is owned only through an unforgeable `PhysFrame` from `mem::claim` (atomic
  FREE→OWNED, or DIRTY→OWNED then zeroed). Allocation *policy* (which frame, alignment search, per-CPU hints) lives
  in `cherub-mm`; never make soundness depend on mm being correct.
- **Scrubbing: a claimed frame is always zero.** Boot RAM starts DIRTY (firmware and bootloader
  leftovers); `claim` zeroes a DIRTY frame before it hands it out, `release` zeroes a frame before
  it goes back to FREE (every reminted kernel or table frame goes through `release`), so FREE means
  free *and* zero and no frame ever carries one owner's data to the next. Callers never zero a
  fresh frame (`DmaSpace`, IOMMU tables, SVM pages, `SharedMemory`, user pages rely on this); keep
  `PhysFrame::zero` for re-zeroing a frame already in use. `FrameCensus::dirty` counts frames never
  claimed since boot; the paging self-test checks fresh 4K/2M/1G blocks and a released frame.
- Owned RAM is accessed by copy (`read_u64`/`write_u64`/`read_bytes`/`write_bytes`/`zero`, volatile
  via the HHDM, bounds-checked), never as `&`/`&mut` handed to safe code, so double-mapped frames
  can't create UB. `DmaSpace::read_bytes`/`write_bytes` build on these for driver DMA buffers.
- All page-table writes, CR3/CR0/CR4/EFER/PAT writes and `invlpg` stay in
  `frame::paging`/`frame::cpu`. The only safe mapping API is `paging::map_frame`
  (an owned `PhysFrame`, RO or RW, **never executable**, only into the dynamic window
  slot 448, VA recycled); `paging::unmap` consumes the `KernelMapping`. Device memory is
  mapped only through `mmio::MmioRegion` (window MMIO area, UC rw- NX), whose `claim`
  refuses RAM-kind memory-map regions, the MSI window `0xFEE00000..0xFEF00000`, addresses
  beyond MAXPHYADDR and overlaps with other claims; accessors are bounds-checked and honour
  holes. The one exception is frame-internal: `MmioRegion::claim_local_apic` (`pub(crate)`,
  `Owner::LocalApic`) maps the 4 KiB xAPIC page named by `IA32_APIC_BASE` (inside the MSI
  window) with every other check kept; only `apic.rs` calls it. Heap (slot 449) and thread stacks (slot 450) are mapped only by `frame::heap` /
  `stack::KernelStack`, rw- NX. `shm::SharedMemory` (1..=512 zeroed owned frames, window SHM
  area, rw- NX, exposed only as `&[AtomicU64]`) unmaps with a shootdown *before* releasing its
  frames. User pages go only through `AddressSpace::map_user_frame` (an owned `PhysFrame`) /
  `map_user_shared` (a `SharedMemory` handle the space keeps alive), into the user half
  `[USER_MIN, user_top())`, r--/rw-/r-x (`UserAccess`; `ReadWriteExecute` only in a space that
  called `AddressSpace::enable_user_wx`, next bullet but one); user tables carry the USER
  bit and `map_leaf` refuses a user/supervisor mix. The top user page `[user_top(), user_limit())`
  is reserved as on Linux (`TASK_SIZE_MAX` = 2^47 - 4096 with 4-level paging): mapping it is
  `MapError::Reserved`, `read_user`/`write_user` refuse it, so no instruction can end at the
  canonical boundary and no `SYSCALL` can leave a non-canonical RCX. Dropping a process root unmaps everything,
  frees user tables, then the root; anything it cannot prove unmapped is leaked, never
  released. Do not add a safe API that maps an arbitrary physical address or VA, or
  edits a PTE directly.
- **Frame lock order:** a process's `regions` lock before the paging `VM` lock; the heap lock
  before `VM` (heap grow/shrink maps pages). **Never allocate or free heap memory, or drop a
  `SharedMemory` handle, while holding `VM`**: collect under the lock, release after it
  (`ProcessRoot::drop` does this; violating it deadlocks CPUs against heap growth).
- Kernel top-level entries (256..511) are all created by `init_kernel_space` and then
  frozen: `AddressSpace::new` copies them into every process root. Never add a kernel
  top-level entry later, and never free a table that hangs directly off a root (empty
  lower tables *are* freed on unmap).
- W^X holds by construction: `PageFlags` has no RWX constructor. Keep it that way.
- **The one user W^X hatch (PUI-42).** `AddressSpace::enable_user_wx` (one way, refused for the
  kernel space) lets `map_user_frame` take `UserAccess::ReadWriteExecute` for a private owned 4 KiB
  frame; the leaf comes from `pte::encode_user_rwx_leaf` (`pub(crate)`: PRESENT|WRITABLE|USER, no
  NX, never 2M/1G), never from `PageFlags`, so no kernel mapping can be RWX and SMEP keeps Ring 0
  off every such page. Shared memory (`map_user_shared`) is never executable. `audit_kernel_wx`
  must stay 0 W+X and 0 USER in the kernel half. The personality decides who may call it (next:
  capability kind 15). Never add a second RWX encoding, a kernel RWX path or a way to clear the
  flag on a live space.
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
  Interrupts stay off across a switch. Scheduling policy lives in `ophanim-agent::sched`.
- **SMP:** every CPU has its own `PerCpu` block (GS base; `gs:[0]` self pointer), GDT,
  TSS (IST1-3 + RSP0) and idle stack; APs come up through Limine MP into `smp::ap_entry`.
  `SpinLock` is IRQ-safe (saves IF, `cli`, restores on drop) and services TLB shootdowns
  while spinning; never hold one across a context switch or a wait on another CPU.
  Every unmap of a kernel mapping (`Tables::unmap`) shoots down the other online CPUs'
  TLBs *before* the frame or pruned tables are released; keep that order.
- **Interrupts:** local APIC in x2APIC mode (MSRs) whenever CPUID offers x2APIC; otherwise
  the **xAPIC MMIO fallback** (`apic::Mode::XApic`): the BSP enables the APIC through
  `IA32_APIC_BASE` (EXTD left clear) and claims that page UC through `claim_local_apic`; every
  register access then goes to the shared page (each CPU's APIC answers at the same physical
  address). Some firmware (AGESA on AM5) clears CPUID's x2APIC bit, so desktops can need it.
  Rules: the BSP picks the mode once (`apic::mode()`); an AP whose mode or base differs is
  parked (never half-enabled); an xAPIC ICR send runs with interrupts off (ICR_HIGH dest << 24,
  then ICR_LOW) between two bounded delivery-status waits, counted in `apic::icr_timeouts()`
  (must stay 0); x2APIC sends are one WRMSR. INIT/SIPI stay with Limine MP (no real-mode code
  anywhere): Aetherion only ever sends fixed IPIs. No 8259, every I/O APIC pin masked. Vectors:
  0x30 timer, 0x40..0xEF allocatable via `irq::alloc_vector` (except 0x80, the `int $0x80` gate), 0xF0 shootdown, 0xF1 wake,
  0xFE APIC error, 0xFF spurious. IPIs, MSI and MSI-X may only target *allocated* vectors
  on online CPUs (a device raising an exception vector would corrupt the trap frame);
  the frame composes every MSI message, and MSI-X tables are holes in driver BAR views.
- **Ring 3 (`frame::user`): user code runs inside a call.** `user::run(&mut UserContext,
  &AddressSpace) -> Exit` enters Ring 3 (SYSRETQ only after a syscall whose RCX/R11 still hold
  RIP/RFLAGS, `user::sysret_ok`; IRETQ for every other entry, so a context the kernel rewrote gets
  every register back exactly) and returns on SYSCALL, a user exception (`Exit::Fault`, never routed to trap handlers) or
  the timer (`Exit::Interrupted`; the IRQ was handled first). It refuses kernel-half RIP/RSP
  and the kernel space, sanitises RFLAGS (only CF/PF/AF/ZF/SF/DF/OF from the context; IF on;
  IOPL/NT/AC/TF/RF never), writes the per-CPU TSS.RSP0 and switches
  CR3 there and back. SYSCALL MSRs: STAR `(0x23<<48)|(0x08<<32)` (Linux's: SYSRET loads CS = base + 16 = 0x33
  and SS = base + 8 = 0x2b; RPL 3 in the base, because AMD loads SS without forcing RPL 3 and an RPL-0 SS
  in Ring 3 made the next IRETQ to Ring 3 raise #GP), LSTAR `syscall_entry`,
  FMASK TF|IF|DF|IOPL|NT|AC|RF, CSTAR `syscall32_entry` (PUI-41: a compat-mode `SYSCALL` on AMD never
  runs a system call; it returns to `run` as `Exit::Fault` #UD with RIP back on the instruction, as
  Intel raises it), `SYSENTER_CS/ESP/EIP` = 0 (SYSENTER raises #GP / #UD); SMEP/SMAP when CPUID has them (`user::init_cpu` on
  every CPU), and UMIP (CPUID 7.ECX[2]): Ring-3 SGDT/SIDT/SLDT/SMSW/STR raise #GP, so no program reads
  the GDT/IDT addresses (kernel image addresses; `UserFeatures::umip`, the `user` self-test runs an
  SGDT). `run` also loads the context's FS base (MSR) and user GS base (into
  `KERNEL_GS_BASE`, which `swapgs` makes live in Ring 3), refusing kernel-half values, and restores / saves
  its SSE state with FXRSTOR64 / FXSAVE64 (per-`UserContext` `FpuState`; `init_cpu` sets
  CR4.OSFXSR|OSXMMEXCPT, CR0.MP, clears CR0.EM|TS, keeps CR4.FSGSBASE off so Ring 3 cannot
  write its own bases). Before every entry `run` reloads SS with the kernel data selector when a Ring-3 trap left it
  null (AMD's SYSRETQ would keep the null descriptor's unusable attributes: Linux's
  `X86_BUG_SYSRET_SS_ATTRS`). Counters: `smp::return_stats()` (sysret, iret, ss_reloads). The timer *and* the wake IPI (0xF1) end a Ring-3 run as
  `Exit::Interrupted`. The kernel stays IRQ-off between `swapgs` points: `common_entry` decides
  `swapgs` from the sign of the current GS base (kernel bases are higher-half, user ones
  never are), so it is right from user, kernel, and the SYSCALL/SYSRET windows. Keep all of
  that, and every SYSCALL/SYSRET/IRETQ-to-user path, inside `user.rs`/`idt.rs`. User ABI:
  `nr` in rax, args rdi, rsi, rdx, r10, r8, r9, result rax; rcx/r11 are clobbered.
- **32-bit user segments (PUI-41, `frame::seg` + `user.rs`; for Wine's pure WoW64).** A context has
  `Segments` (CS, SS, DS, ES, FS, GS as user code left them), three per-thread TLS descriptors
  (GDT 12..=14, `set_tls` / `tls`: Linux's `set_thread_area`) and a `SyscallAbi`. `run` enters
  CS 0x33 or **0x23 only with EIP <= 0xFFFF_FFFF**, SS only if `seg::check` finds a present DPL-3
  *writable 32-bit data* descriptor (refused: `Refusal::BadSegment` / `BadRip`); DS/ES/FS/GS that do
  not check are entered null. It installs the TLS slots in the per-CPU GDT, syncs the per-CPU LDT
  from the address space (`AddressSpace::set_ldt_entry` / `ldt_entries` / `copy_ldt_from`; at most
  `seg::LDT_ENTRIES` = 512 entries, a key per change so a CPU copies only what changed; other threads
  see a change at their next kernel entry) and loads LDTR (null without an LDT). **Only 32-bit
  data descriptors exist** in the TLS slots and the LDT (`seg::Descriptor::tls` / `ldt`: Linux's
  `fill_ldt`, refusing code, conforming and 16-bit segments), so no 16-bit SS can ever leak ESP's
  high half (Linux's espfix is never needed) and no user code segment but 0x23/0x33 exists. A
  non-null FS/GS selector carries its base (no MSR write; the base shadow is invalidated);
  `set_fs_base` / `set_gs_base` null the selector, as `ARCH_SET_FS` does. SYSRETQ only for CS 0x33 /
  SS 0x2b after a 64-bit `SYSCALL`; everything else (0x23, `int $0x80`, a rewritten context) leaves
  with IRETQ and the context's own CS/SS. `int $0x80` (vector 0x80, a DPL-3 gate, never allocatable
  by `irq::alloc_vector`) returns as `Exit::Syscall` with `SyscallAbi::Int80` (`syscall()` then reads
  EAX and EBX, ECX, EDX, ESI, EDI, EBP, 32 bits each). Signal frames save CS/SS in `REG_CSGSFS` (GS/FS
  written 0, as Linux's), the handler runs on 0x33/0x2b with the other selectors kept, and
  `rt_sigreturn` restores CS/SS from the frame with RPL 3 forced; `run` then refuses anything that
  does not check. `reset_segments` (exec) clears it all.
- **Signals and Syscall User Dispatch (`frame::signal`).** The frame owns the x86-64 Linux
  `rt_sigframe` layout (pretcode, 304-byte `ucontext_t` with `mcontext` gregs at +40, 128-byte
  `siginfo_t`, 64-byte-aligned 512-byte FXSAVE64 image; 128-byte red zone skipped; handler RSP
  = 16n + 8) and every write of a redirected RIP: `deliver` / `deliver_fault` / `redirect_syscall`
  build the frame through `UserMemory` (validated copies only) and point RIP at the handler with a
  reset FPU; `deliver_fault` also writes the exception (`Trap`: vector, error code, CR2) into
  `REG_TRAPNO` / `REG_ERR` / `REG_CR2`, and `UserContext::x87_status` (FCW, FSW) is read-only;
  `sigreturn` restores GPRs/RIP/RSP/RFLAGS from the frame but forces the user CS/SS, and loads
  the FPU image only if its MXCSR passes this CPU's MXCSR_MASK (otherwise nothing changes and the
  personality kills the thread). Both resume with IRETQ (RCX/R11 exact); `user::run` still refuses
  kernel-half RIP/RSP and sanitises RFLAGS on the next entry. `restart_syscall` (an interrupted
  call under `SA_RESTART`) only moves RIP back over the 2-byte `SYSCALL` and puts the call number in
  RAX (resumed with IRETQ). `SyscallDispatch` (per
  `UserContext`) holds the SUD exclusion range + selector address and only *decides*
  (`Filter::{Allow, Block, ...}`); whether a SIGSYS is deliverable is the personality's policy.
  Never add a safe API that sets a context's RIP or CS/SS to an arbitrary value outside this
  module.
- **FS/GS bases:** `UserContext::set_fs_base` / `set_gs_base` (user-half only) reset the
  context's segment token. `user::run` skips both WRMSRs when this CPU's per-CPU shadow
  (`seg_token`, `seg_fs`, `seg_gs`) shows that it last loaded exactly these bases for this very
  context, so a Wine thread resumed on the same CPU pays no MSR write. Any new path that writes
  `MSR_FS_BASE` / `KERNEL_GS_BASE` must update or clear that shadow. Counters:
  `smp::segment_base_stats() -> (written, skipped)`.
- **Context images (checkpoints).** `UserContext::save_image` serializes a context into a
  `ContextImage` (`CONTEXT_IMAGE_BYTES` = 704: version + SUD flag, GPRs/RIP/RSP/RFLAGS, FS/GS
  bases, SUD range + selector, the FXSAVE64 image). `UserContext::from_image(image, limit)` is
  the **only** other sanctioned way to build a context with a chosen RIP: it refuses a bad
  version or flags, RIP outside `[USER_MIN, limit)`, RSP/FS/GS at or above `limit` (clamped to
  2^47), a SUD configuration `SyscallDispatch` refuses, and an MXCSR this CPU's MXCSR_MASK
  refuses; RFLAGS are sanitised, the segment token is fresh and the context resumes with
  IRETQ. Images are opaque bytes outside the frame (`ophanim-snap` stores and MACs them). Keep
  every page-copy and register helper for checkpoints in the frame; `power-ext` and
  `ophanim-snap` stay `forbid(unsafe_code)`.
- **User memory copies** go only through `AddressSpace::read_user` / `write_user`: every page
  of the range is checked under the regions lock first (any mapping for reads, a private rw-
  page for writes; shared regions refused), then copied through the owned frames. Nothing is
  copied on failure (`UserFault { addr, write }`). Never dereference a user pointer.
  The one **user-atomic** primitive is `AddressSpace::rmw_user_u32(va, mem::Rmw)` (4-byte
  aligned, a private rw- page checked under the regions lock, like `write_user`): one locked
  read-modify-write through the owned frame (`PhysFrame::rmw_u32`: `Swap` = `XCHG`, `Add` =
  `LOCK XADD`, `Or`/`AndNot`/`Xor` = a `LOCK CMPXCHG` loop of at most `RMW_ATTEMPTS`, then
  `UserRmwError::Contended`), inline asm on the HHDM address, so no reference is made and user
  threads on other CPUs never lose an update. `FUTEX_WAKE_OP` is its user.
- `smp::set_idle_hook` lets idle APs run scheduler work (called with interrupts off);
  `smp::kick` sends the wake IPI. `cpu::rdrand64` is CPUID-gated and only ever mixed.
  `smp::barrier_all` (the personality's `membarrier`) posts a barrier-only request through the
  shootdown path (`SHOOT_VA` = a non-canonical marker, no TLB flush) and returns once every other
  online CPU fenced and acknowledged it; whatever it ran (Ring 3 included) resumes through a
  serializing return. Call it with no spinlock held. Counted in `smp::barriers_issued()`, never in
  the shootdown counters.
- **DMA: frame validates, iommu decides.** `pci::init` clears bus mastering on every
  endpoint; `pci::set_bus_master(on)` is refused unless an enforcing IOMMU covers the
  device (`iommu::guards`). IOMMU units (found by the frame in its own DMAR/IVRS copies)
  start in default deny and are never switched off. A `iommu::Domain` maps only owned
  4 KiB `PhysFrame`s (below 2^39, never the MSI range) and returns a frame from `unmap`
  only after the IOTLB invalidation completed; dropping a domain detaches its devices
  first. A domain may also map pages of a `SharedMemory` (`Domain::map_shared`, r-- or rw-): it
  holds a handle until `unmap_shared`'s invalidation completed, so device-visible buffers (GPU
  dumb buffers) can be shared with Ring 3 without ever being freed under the device.
  `Domain::map_shared_range` / `unmap_shared_range` do a whole region with **one** IOTLB
  invalidation (every IOVA checked first; unmap clears every entry, invalidates once, and only
  then drops the handles, all of them kept if the invalidation fails). `DmaSpace::map_shared` /
  `unmap_shared` use them: per-page invalidation made a 1 MiB window cost 256 invalidations.
  **VT-d invalidation is queued (QI)** whenever ECAP.QI is set: a firmware-left queue is drained
  and switched off, then one 4 KiB queue (256 legacy 128-bit descriptors, IQA.QS = 0) and a status
  page; every request (context-cache + IOTLB, global, DW/DR only where CAP.DWD/DRD) is followed by
  an invalidation wait (status write + fence) and returns only after the unit wrote that request's
  sequence number. A refused descriptor (IQE) is overwritten with the wait so the queue drains,
  and the request fails (`InvalidationFailed`: callers keep, never release, the frames). Only a
  unit without QI uses the CCMD / IOTLB registers (never both). The boot line says `queued` or
  `register invalidation`; `iommu::queued_invalidations()` counts completed waits.
  **Interrupt remapping (AMD-Vi; VT-d is v4.2, on top of QI):** on when the unit's IVRS IVHD lists an I/O APIC
  (special entry 0x48, variety 1: Linux's test; QEMU emits one only with `intremap=on`, and a
  DTE with IV set on a QEMU unit without it blocks every MSI). Then every DTE's interrupt
  quadword starts as **abort** (IV, IntCtl 00; INIT/EINT/NMI/LINT0/LINT1 pass bits clear), so a
  device without a table interrupts nothing, whatever it writes to `0xFEE00000..0xFEF00000`.
  A device that enables MSI / MSI-X gets one 4 KiB table (512 legacy 32-bit IRTEs: the target's
  IOMMU has no XTSup, so the destination is an 8-bit xAPIC ID; a larger one is refused) keyed by
  its requester ID (the IVRS alias when it has one, whose DTE is switched too; a requester another
  device's table holds -> `AliasInUse`). Index 0 = MSI, MSI-X entry n = n + 1 (n <= 510); the
  frame composes the remapped message (`pci::message`: address `0xFEE00000`, data = index, so
  delivery mode stays fixed) only *after* the IRTE was written and `INVALIDATE_INTERRUPT_TABLE`
  + `COMPLETION_WAIT` completed. `disable_msi` / `mask_msix` clear the entry (invalidated); the
  last one puts the DTEs back to abort, invalidates, and only then frees the table (kept,
  never released, if an invalidation fails). `iommu::remap_stats()` / `remap_entries(addr)`
  report tables and live entries (0 between self-test runs). QEMU logs no event for a blocked
  interrupt (`amdvi_mem_ir_write`: "TODO: log the event"); hardware logs `IO_PAGE_FAULT` /
  `INVALID_DEVICE_REQUEST`.
  **DMA aliases (AMD-Vi):** the IVRS alias entries (0x42 alias select, 0x43 + 0x04 alias range)
  are parsed per unit; `Domain::attach` programs the device's DTE *and* its alias's (the
  requester ID a bridge puts on its DMA, as Linux's `clone_aliases`), refuses an alias already
  attached elsewhere (`AliasInUse`), and detach / drop deny both. `iommu::dma_alias(addr)` reports
  it. A device is never its own alias.
  **ASPM:** `pci::disable_aspm(addr) -> AspmWas` clears Link Control ASPM (L0s/L1) on every
  function of the device's bus, then on its upstream port (r8169's
  `pci_disable_link_state`: the RTL8125 drops packets and wedges in L1 on many boards), and
  reports what was on. It writes nothing when ASPM was already off.
  Drivers follow the order in `seraph_nvme::hw::attach`: refuse unless `iommu::guards`,
  attach to a fresh domain, *then* bus mastering on, *then* show the device queue memory;
  detach in reverse (device shut down, MSI-X masked + vectors freed, bus mastering off,
  domain dropped last).
- **VirtIO (`frame::virtio`):** `virtio::probe` walks a modern VirtIO PCI function's vendor
  capabilities (id 0x09: common / notify / ISR / device windows), checks each window lies inside
  its BAR (mapped once through `pci::map_bar`, so MSI-X tables stay holes) and exposes only
  bounds-checked `read*/write*(Window, offset)` and `notify`. Virtqueue rings and command
  buffers are ordinary DMA pages (`DmaSpace`), so the driver crate stays safe.
- **Hardware virtualization (`frame::svm`, `frame::vmx`; mechanism only).** All of VMRUN, VMCBs,
  nested page tables and the host save areas live in `svm.rs`; `seraph-hv` only sets guest
  registers and reads exits. Rules:
  - `svm::enable_all` sets `EFER.SVME` on every online CPU (CPUID-gated, refused when
    `VM_CR.SVMDIS`), with a per-CPU `VM_HSAVE_PA` page and a per-CPU host-state page; the I/O and
    MSR permission maps (2 MiB, all ones: every port and MSR intercepted) are shared and never
    freed.
  - A guest reaches only pages of `SharedMemory` regions mapped into its `NestedSpace` (r--,
    rw- NX or r-x, **never rwx**); the space holds each region until it is dropped, and its table
    frames are never visible to safe code.
  - Every VMCB intercepts VMRUN and the rest of SVM, every port and MSR, INTR/NMI/SMI/INIT,
    HLT, CPUID, INVD, WBINVD, XSETBV, MONITOR/MWAIT, task switches, shutdown, every exception,
    CR0/CR3/CR4/CR8 writes and every debug-register access; `Vcpu::run` re-asserts them. Safe
    code cannot change intercepts, permission maps, nested paging, the nested root or the ASID.
  - `run` flushes the guest TLB on every VMRUN, borrows the space for the whole run, runs with
    interrupts off and GIF clear around VMRUN (`V_INTR_MASKING`: a host interrupt ends the
    slice as `#VMEXIT(INTR)`), and saves the host's FS/GS/TR/LDTR/`KERNEL_GS_BASE`/SYSCALL MSRs
    with VMSAVE before VMLOAD of the guest's (and back before STGI): a guest that reloads GS
    can never leave its base on the host.
  - `vmx.rs` is **detection and structures only**: CPUID + `IA32_FEATURE_CONTROL` /
    `IA32_VMX_*` reads (only when CPUID reports VMX), VMCS field encodings, EPT entries (W^X)
    and the EPT pointer, host-tested. Never issue VMXON/VMLAUNCH without an explicit design
    change and a way to exercise it (QEMU's TCG has no VMX).
- **TPM / measurement primitives (mechanism only).** `tpm::probe` finds a TPM 2.0 through the
  ACPI `TPM2` table (start method 6 = FIFO/TIS or 7 = CRB with the PC-client control area
  `0xFED40040`; anything needing ACPI methods is refused) and claims only the locality-0 window
  `0xFED40000 + 4 KiB` as `MmioRegion` (`Owner::Tpm`); the command protocol is the safe
  `ophanim_attest::tpm` driver. `cpu::confidential()` reads CPUID 0x8000001F / leaf 0x21 and the
  `SEV_STATUS` MSR (only when CPUID reports SEV) and enables nothing; `cpu::protections()` reads
  CR4.SMEP/SMAP + EFER.NXE. `paging::audit_kernel_wx()` walks the live kernel half under `VM`
  (read-only, allocation-free) counting W+X and USER leaves; `paging::kernel_image()` is a
  `'static` view of text..rodata_end (never writable, so never aliased by a writer). Keep these
  read-only: no safe API may write a PCR-relevant register, MSR or page-table entry here.
- **Machine power (`frame::power`, mechanism only).** Safe code chooses only the transition
  (`reset`, `power_off(slp_typ_a, slp_typ_b)`, `halt_all`) and the 3-bit S5 sleep types, never a
  port or address: the registers come from the frame's own FADT copy (RESET_REG only with
  RESET_REG_SUP, I/O or memory space; PM1a/PM1b control + status blocks in I/O space, none on a
  HW-reduced platform) or are the fixed legacy reset ports. Every entry first stops the other
  CPUs (`STOPPING` set, wake IPI to each; `irq::dispatch` halts any CPU that takes an interrupt
  while it is set; the wait is bounded) and never returns. Reset order: FADT reset register,
  0xCF9 (0x02 then 0x06), the 8042 pulse (0x64 <- 0xFE, only if IAPC_BOOT_ARCH says there is one
  or the FADT predates the flag), then a triple fault (empty IDT + `int3`). Soft-off clears
  WAK_STS, writes SLP_TYP to PM1a/PM1b, then SLP_TYP | SLP_EN; a machine that stays on halts.
  `power_off` refuses (before stopping anything) without a PM1a control block. The ACPI walker
  also copies the DSDT the FADT points at (X_DSDT over DSDT) so policy can read `\_S5_`.
- **Bare-metal clocks and CPU facts (mechanism only).**
  - `rtc::read(century)` reads the CMOS RTC through ports 0x70/0x71 under the frame's `CMOS`
    lock. It waits for status A's update-in-progress bit to clear and accepts only two identical
    snapshots. It never sets the NMI-disable bit, never reads status C and writes no CMOS
    register. It refuses a century index outside CMOS RAM (0x0E..=0x7F) and reports
    `NotPresent` when status A and B both float to 0xFF. It returns raw register bytes:
    BCD/binary, 12/24 h and range decoding are `seraph_hal::rtc`'s policy.
  - `hpet::probe()` claims only the ACPI `HPET` table's 1 KiB block (system-memory GAS,
    non-zero, 1 KiB-aligned) as `MmioRegion` (`Owner::Hpet`). `MmioRegion::claim` stays
    `pub(crate)`: safe crates get device windows only through frame probes like this and
    `tpm::probe`.
  - `cpu::memory_encryption()` reads CPUID 0x8000001F and, only when it reports SME or SEV on
    an AMD CPU, `SYSCFG` (0xC0010010: SME enabled, SNPEn). It enables nothing.
    `cpu::vendor_string` returns the CPUID vendor.
  - `Framebuffer::from_static` builds a view over a caller-owned `'static [AtomicU32]` (host
    tests, padded strides). It checks width <= stride, a valid pixel format (non-overlapping
    channels) and `stride * height` <= the slice. Limine framebuffers are taken from the first
    usable entry of up to 8, with overflow-checked sizes.

### 3. Boot / execution model
- Ring 0 is **64-bit long mode only**, entered via **UEFI + Limine Boot Protocol**.
- **No** legacy BIOS, MBR, El Torito BIOS image, `limine bios-install`, real/protected
  mode, multiboot, or any 32-bit Ring-0 code. The ISO is UEFI-only.
- Kernel is an ELF64 higher-half executable at `0xffffffff80000000`
  (`code-model=kernel`, `relocation-model=static`); `xtask` rejects anything else.
- CPU tables (frame-owned, loaded in `_start` before anything else can fault):
  GDT (Linux's user selectors, PUI-41) `null | kcode 0x08 | kdata 0x10 | - | ucode32 0x23 |
  udata 0x2b | ucode64 0x33 | - | TSS 0x40 (2 slots) | LDT 0x50 (2 slots) | TLS 0x63 0x6b 0x73`
  (STAR base 0x23; no 32-bit kernel segment, no 16-bit segment anywhere). IST1 = #DF, IST2 = NMI,
  IST3 = #MC. All 256 IDT vectors are present interrupt gates, DPL 0 except #BP and 0x80 (DPL 3, as
  on Linux: a Ring-3 `int3` raises #BP, an `Exit::Fault` like any user exception; `int $0x80` is the
  i386 system call; `int n` to any other vector from Ring 3 raises #GP). Legacy 8259 PIC is masked.
- The kernel runs on the frame's boot stack, not Limine's. Every kernel/IST stack has an
  unmapped guard page beneath it, so overflow becomes #PF → #DF on IST1, never a triple
  fault. Don't move #DF off its IST or remove guards; `selftest stack-overflow` checks this.
- Paging: Limine is asked for 5-level (LA57) and falls back to 4-level; the frame
  detects the mode from CR4.LA57 and supports both. `kmain` calls
  `cherub_mm::init()` then `paging::init_kernel_space()`, which builds Aetherion's root:
  kernel image 4K pages (text r-x, rodata+GOT r--, data/bss/stacks rw- NX, guard pages
  absent), HHDM rw- NX over RAM-like regions with 1G/2M pages (kernel frames aliased r--),
  framebuffer write-combining; then PAT (= Limine's layout), EFER.NXE, CR0.WP, CR3.
  Bootloader-reclaimable memory is not reclaimed yet; APs load the same kernel CR3.
  `kmain` then calls `cherub_mm::init_heap()` (sizes the arena, registers the policy,
  `reconcile`s the frame bitmap with the frame's boot allocations) and bootstraps the
  `init` agent. Boot allocations taken after `cherub_mm::init()` must be followed by
  `FrameAllocator::reconcile()`. Then `platform`: ACPI walk (RSDP -> XSDT, falling back to the
  RSDT; checksums; up to 256 tables, which may span adjacent memory-map regions of one kind;
  copies of MADT/MCFG/DMAR/IVRS/FADT/HPET), IOMMU default deny, PCI (ECAM, bus mastering
  off), local APIC (x2APIC, else xAPIC MMIO) + I/O APIC masking + LAPIC timer calibration +
  100 Hz tick. Calibration sources,
  in order: CPUID 0x15 crystal (GenuineIntel only; AMD's LAPIC is always measured), the
  hypervisor leaf, the ACPI PM timer, and the HPET when there is no PM timer (HW-reduced ACPI).
  The HPET block is released after use. Then the **wall clock** (`platform::init_rtc`): the CMOS
  RTC read as UTC (FADT century register when it names one; a bad one is retried without it),
  unless the FADT says there is no CMOS RTC. An unreadable clock, an invalid date or a date
  before 2026-01-01 (unset clock, flat battery) falls back to 2026-01-01 00:00:00 UTC
  (`FALLBACK_EPOCH_SECS`). `platform::realtime_ns()` extrapolates it with the TSC, and the
  personality's `CLOCK_REALTIME` uses it. Then AP start-up (its wait is spin-bounded even with
  no clock) and CPU/cache topology.
- `kmain` then brings up Ring 3 on every CPU (`platform::init_ring3`) and IPC (`ipc::init`):
  the `RINGS` table and the intent `BUS`, root namespace owned by `init`, top-level namespaces
  `file`, `window`, `agent`, `sys`, `app` (Ring-3 intents, `/dev/aetherion-bus`) and the kernel
  intents `sys.status` and `agent.query` (answered in the kernel for Ring-3 callers:
  `ipc::kernel_answer`).
  Then `usb::init`: every xHCI (class 0C:03:30, up to 8, address order) attached behind its own
  IOMMU domain (`seraph_usb::hw::attach`: refused without an enforcing IOMMU, fresh domain
  *before* bus mastering, IOVAs below 4 GiB for controllers without AC64, interrupter 0 on MSI-X
  entry 0 or MSI on CPU 0), BIOS handoff, reset, root ports and the USB 2.0 hubs behind them
  enumerated (up to five hub tiers; USB3 hubs listed only); HID boot keyboards and mice (and
  Consumer-page media / assistant keys) are read by the `usb-keeper` thread, which also follows hot plug
  on root ports and hub ports. Bulk-Only mass-storage sticks are set up and every one's GPT is read
  and validated (`seraph_hal::gpt`); the
  **boot disk** is the USB disk whose GPT disk GUID *and* boot partition GUID are the ones Limine
  reported for the kernel file (`boot::BootMedium`, from the Executable File request), never "the
  first stick"; two disks with that GUID (a cloned stick) make neither the boot disk. Logged per
  disk (`[boot disk]` / `[not the boot disk]`) and on the inventory's `boot` line (`usb::boot_disk`).
  **USB writes (#27b):** only when the boot disk was found uniquely (`BootSearch::Found`), its
  `SOVLOGS` partition is planned (`seraph_hal::logpart::plan`: exact GPT name, basic data type,
  FAT32 with preallocated root-directory record files) and the kernel builds the one
  `seraph_usb::xhci::WriteWindow` from the record files' extents, after checking every extent lies
  inside the GPT usable range and outside the ESP (`usb::LogDisk`, `usb::logs()`). `log_write`
  writes in place (read-modify-write of partial blocks, one WRITE per run, SYNCHRONIZE CACHE). The
  GPT, the ESP, the log volume's boot sector / FSInfo / FATs / directories and every other disk are
  never written: no window names them. Logged as `usb         logs SOVLOGS (...)` and on the
  inventory's `boot` line (`writes: SOVLOGS #N records only`); every other USB disk stays read-only.
  **Persistent `/data` (#27c-1): the second and last window.** On the same uniquely found boot disk
  (and only there), `seraph_hal::datapart::plan` looks for exactly one partition named `SOVDATA`
  with the Aetherion data type `41455448-4441-5441-A000-534F56444154` (`gpt::types::AETHERION_DATA`),
  block size 512..=4096 dividing 4 KiB, a 4 KiB-aligned start, at least 1 MiB, inside the GPT usable
  range and outside the boot partition and every other partition (a trailing partial 4 KiB block
  is left out). The kernel then builds a second `WriteWindow` of exactly that one extent
  (`usb::DataPart`, `usb::data_part()`), logged as `usb         data SOVDATA (partition #N, size):
  LBA a..=b writable`. Two sticks with the boot disk's GUID, a missing / doubled / mistyped /
  misaligned partition: no window, nothing written. The GPT, the ESP, `SOVLOGS`' metadata, every
  other partition and every other disk (USB or NVMe) remain unwritable by construction.
  Then `attest::init` (before storage: the volume key derives from the machine key): TPM probe,
  entropy (RDRAND, TSC jitter, TPM `GetRandom`), the **machine key** (TPM NV index
  `attest::NV_MACHINE_SEED`, created once; without persistent NV a per-boot key), the ML-DSA-65
  attestation key (from the machine seed: persistent with a TPM), measurements (kernel image ->
  PCR 8, AK + key source -> PCR 11, security invariants -> PCR 10), agent `attest` (child of
  `init`) serving `attest.quote` / `attest.verify` / `attest.hid_batch` in a new `attest`
  namespace, thread `attest-keeper`; `init` holds the original `Object::Attest(1)` capability.
  Then `storage::init`: NVMe controllers (class 01:08:02, up to 8, address order) are attached
  behind the IOMMU (one I/O queue + MSI-X vector per CPU), and the first AetherionFS volume on a
  namespace 1 is mounted (boot never formats), served by agent `cherub-fs` (`file.open`,
  `file.snapshot.create`, `file.snapshot.rollback` in the `file` namespace; `init` holds
  the original `Object::Volume` capability). **Bare metal is non-destructive:** a controller
  without a valid AetherionFS superblock is never written. Only its superblock slots are read,
  nothing of it is served, and it is detached again; selftest builds keep the first one for
  the NVMe self-test, which formats its own scratch image. Never serve a raw namespace of a
  controller that does not hold the mounted volume: a desktop's Windows/Linux drive must never
  reach a writer. **RAM root:** if no NVMe volume was mounted and Limine loaded a module whose
  path ends in `.pfs` or `rootfs.img` (`module_path:`; `cargo xtask usb-image --rootfs`), it is
  copied into owned 4 KiB frames (`storage::RamDisk`, one frame per block, never one large
  allocation) and mounted as the boot volume (`RootDisk::Ram`), logged as `aetherionfs mounted
  module /boot/rootfs.img in RAM (volatile, N MiB)` and shown as the inventory's `root` line. It is
  writable and volatile: writes, commits, snapshots and the `reboot`/`poweroff` commit reach only
  the copy; the module bytes are never written (the frame exposes them as `boot::Module`, a
  KernelAndModules range checked against the memory map, mapped read-only in the HHDM, read only
  by copy). An NVMe volume always wins, nothing is formatted, and the volume key stays per boot
  without a TPM. If the mounted controller has namespace 2
  (`storage::LANE_NSID`, never the AetherionFS namespace), it is served raw to bypass lanes
  (`NvmeLanes`); `init` holds the original `Object::BlockLane(2)` capability. Namespace 3
  (`storage::KV_NSID`), if present, is reserved raw as the KV-cache cold tier
  (`Storage::kv_cold`, an `NvmeLanes` only `kv.rs` uses).
  Lock order: `STORAGE` before `RINGS` / `BUS` before the agent registry (`with_registry`).
  Then `data::init`: if the boot disk's `SOVDATA` window exists, its AetherionFS volume is mounted
  as volume 2 (`data::DATA_VOLUME`; `RootDisk::Usb(UsbDisk)`, reads and writes through
  `usb::data_read` / `data_write` / `data_flush`, so every write is checked against the window
  first) and served as `/data`; `init` holds the original `Object::Volume(2)` capability (kind 14
  `DataVolume` in Ring 3). **It is never formatted by the kernel**: a partition without a valid
  superblock is logged (`holds no AetherionFS volume ... never formatted`) and left alone. The
  volume key derives from the machine key as the root's does. Its device borrows the `USB` guard
  for one volume operation (`data::with`: `DATA`, then `USB`, then the registry), so no sleeping
  lock is ever taken under the registry spinlock (xHCI waits spin on the TSC clock with interrupts
  off, as NVMe root I/O does under the registry). Power transitions commit the root, then `/data`.
  **Encrypted `/data` (#27c-2):** a partition whose superblock slots carry a format-3 lock header
  (`AetherionFs::lock_headers`) is served **locked** (`data::locked()`, logged `holds an encrypted
  AetherionFS volume (Argon2id M MiB, t = T, p = P): locked until /dev/aetherion-data unlocks it`):
  the kind-14 capability is minted as for a plain volume, but `data::with` has no volume (the
  personality's `/data` paths answer `ENOENT`). `data::unlock(passphrase)` (the personality's
  `/dev/aetherion-data` job, `LINUX` dropped) holds `DATA` (one attempt at a time), reads the lock
  headers with the `USB` guard lent, **gives `USB` back** for Argon2id (input keeps flowing; between
  its segments the thread blocks for a tick, so the CPU takes interrupts and shootdowns), unwraps
  the volume key (`cherub_fs::crypt::unwrap`, caps m <= 256 MiB, t <= 10, p <= 8), then lends `USB`
  again for `mount_unlocked`. A wrong passphrase doubles the wait before the next attempt (1 s ..
  256 s, `data::status()`: state, failures, retry ms; lock-free). The attribute key of an encrypted
  volume is its own (not the machine key's), so the stick works on any machine. Never unlocked by the
  kernel itself, never formatted, never re-keyed.
- `gpu::init` (after storage) attaches the first modern VirtIO-GPU (1AF4:1050) behind the IOMMU
  (`seraph_gpu::hw::attach`: refused without an enforcing IOMMU or without
  `VIRTIO_F_ACCESS_PLATFORM`, fresh domain *before* bus mastering, controlq completion on an MSI-X
  vector on CPU 0) under the KMS core; `init` holds the original `Object::Gpu` capability.
  Without one (bare metal, an unsupported GPU) the **GOP fallback** drives `/dev/dri/card0`:
  `kernel::gpu::KGpu` is `Virtio(PciGpu)` or `Gop(GopGpu)` (`seraph_gpu::gop`, simpledrm-style:
  one fixed mode = the framebuffer's resolution, dumb buffers in `SharedMemory`, flushes blit the
  scanned-out buffer with format/stride conversion, no DMA and no IOMMU domain). While a client
  scans out, `gpu::GOP_ACTIVE` is set and the console stops drawing on the framebuffer, decided
  **per byte** by `seraph_hal::fbcon::Screen` (a drain that began before the client took the
  screen draws nothing more; serial and the console's cell grid keep everything). Turning a
  scanout on waits for a console draw already in progress (`console::screen_taken`, so an
  in-flight scroll never lands on the client's first frame); turning the last one off repaints
  the whole grid (`console::screen_released`, under the drain token via `Sink::refresh`); a
  panic takes the screen back and repaints. Self-test builds use the fallback only in the
  `desktop` case (`GOP_FALLBACK`), so the other cases keep their device set. `kv::init` needs a
  VirtIO-GPU (the GOP has no device window).
- `kv::init` then `accel::init` (after the GPU, only if both the GPU and NVMe namespace 3 are
  up; otherwise nothing starts and no capability is minted): agent `kv` (child of `init`) with a
  new top-level `kv` namespace serving the `kv.status` / `kv.evict` / `kv.restore` intents, the
  `KvManager` and the `kv-governor` thread; then the unified accelerator scheduler (simulated NPU
  + CPU int8 engine), its `accel` executor thread and `Object::Accel(1)` for `init`.
- `linux::init` (after storage, if a volume is served) starts the Linux personality: agent
  `linux` (child of `init`) with a delegated READ|WRITE|EXECUTE|GRANT volume capability (EXECUTE:
  Ring-3 directory snapshots), WRITE|GRANT on the `app` namespace and EXECUTE|GRANT on
  `sys.status` / `agent.query` (`/dev/aetherion-bus`) (and, if a GPU is
  up, a READ|WRITE|EXECUTE|GRANT GPU capability). It also gets a READ|WRITE|GRANT
  `Object::NtSync(1)` capability (minted for `init` here) and, if lanes are served, a
  READ|WRITE|GRANT block-lane capability, and if attestation runs a READ|EXECUTE|GRANT
  `Object::Attest` capability (`/dev/aetherion-attest`). It also gets READ|GRANT on `Object::Input(1)`
  (`/dev/input/event*`, minted when an xHCI is up) and EXECUTE|GRANT on `Object::Power(1)`
  (`reboot`); `init` keeps both originals. When the boot disk's log partition is served
  (`usb::logs()`) it gets READ|WRITE|GRANT on `Object::Logs(1)` (`/dev/aetherion-logs`, the record
  files from `usb::log_files`; `init` keeps the original). It always gets EXECUTE|GRANT on
  `Object::InetProvider(1)` (`/dev/aetherion-inet`) and READ|GRANT on `Object::KernelLog(1)`
  (`/dev/kmsg`, `syslog`; `init` keeps both originals), and EXECUTE|GRANT on `Object::WxCompat(1)`
  (capability kind 15, `prctl(PR_AETHERION_WX)`, PUI-42; `init` keeps the original). When `/data` is mounted it gets
  READ|WRITE|EXECUTE|GRANT on `Object::Volume(2)` (`Config::data`; `init` keeps the original). The mesh starts later, so `linux::attach_net` (right
  after `net::init`) delegates READ|WRITE|EXECUTE|GRANT on `init`'s `Object::Net` and
  READ|WRITE|GRANT on its `Object::NetPolicy` to it (`/dev/aetherion-net`, `Linux::set_net`) and
  hands it the NIC list (`Linux::set_nics`). `linux::init` also hands over the hardware inventory
  (`Linux::set_inventory`, built by `linux::inventory`: CPUID, every CPU's placement and caches
  from `platform::cpu_records`, the PCI functions with their subsystem IDs, the NVMe controller
  holding the volume from `storage::served_nvme`, `gpu::card`), taking `GPU` before `LINUX`.
  Processes get attenuated copies at spawn: Input READ; Power EXECUTE, Net READ|WRITE|EXECUTE,
  NetPolicy READ|WRITE, Logs READ|WRITE, InetProvider EXECUTE, KernelLog READ, volume and `/data`
  (kind 14) READ|WRITE|EXECUTE and `app` WRITE only for
  processes that may write the volume (Net READ, NetPolicy READ, Logs READ and `/data` READ otherwise); EXECUTE on the kernel intents for every
  process. A forked child gets at most its parent's rights masked by the parent's child scope
  (`PR_AETHERION_CAPS`, see the scopes bullet). Only the
  volume capability is required: a device capability that `init` has revoked is skipped, not
  fatal. With a USB keyboard attached (normal builds; the `desktop` self-test) the terminal
  follows it (`usb::attach_tty_if_keyboard`, or on a hot-plugged keyboard's first key). The idle hook
  is installed so APs run user threads. A normal boot then runs `/sbin/init` from the volume
  and waits for it.
- `ext::init` (after `linux::init`): agent `ext` (child of `init`) with a new top-level `ext`
  namespace serving `ext.load` / `ext.invoke` / `ext.unload`, thread `ext-keeper`; `init` holds the
  originals `Object::ExtRuntime(1)` and `Object::ExtHost(Class::ALL)`. Then `snap::init`: agent
  `snap` (child of `init`), a top-level `snap` namespace serving `snap.create` / `snap.restore` /
  `snap.fork` / `snap.drop`, thread `snap-keeper`, a per-boot random MAC key; `init` holds the original
  `Object::Snap(1)`.
  Then `adapt::init` (needs the personality and `snap`): agent `adapt` (child of `init`), a
  top-level `adapt` namespace with `adapt.missing_symbol` (sent by the service; providers get
  READ to listen) / `adapt.install_shim` / `adapt.export_bundle` / `adapt.retire_shim`, a
  READ|WRITE|EXECUTE volume capability (working-directory snapshots), a per-boot secret bundle
  seed, thread `adapt-keeper`; `init` holds the original `Object::Adapt(1)`; the personality is told
  to block missing Win32 symbols (`set_adapt`).
- `hv::init` (after `adapt::init`): SVM enabled on every CPU when usable (`hw::bring_up`), agent
  `hv` (child of `init`) with a new top-level `hv` namespace serving `hv.create` / `hv.run` /
  `hv.destroy`, thread `hv-keeper`; `init` holds the original `Object::Hypervisor(1)` and one
  `Object::PciDevice(bdf)` per passthrough candidate. Then `net::init`: every modern VirtIO-Net
  (1AF4:1041) and Realtek RTL8125 (10EC:8125 / 10EC:3000), up to 4 together in address order,
  attached behind its own IOMMU domain (`power_net_mesh::hw::attach` / `attach_rtl8125`, same
  order as the GPU; the RTL8125 on MSI-X entry 0, else MSI) with address `10.77.0.(i + 1)` and
  its receive area posted (the RTL8125 after `pci::disable_aspm`); the boot log shows each
  RTL8125's chip, MAC and live link, then a `bring-up:` line (what its firmware left on and was
  cleared, PHY wake / autoneg restart, ASPM turned off, timeouts, DMA alias, MSI-X or MSI vector,
  status bits seen, counters). Agent `net`
  (child of `init`) with a top-level `net` namespace serving `net.status` / `net.policy` /
  `net.stream`, thread `net-keeper`; `init` holds the originals `Object::Net(1)` and
  `Object::NetPolicy(1)`. Without a NIC nothing starts (`net         no VirtIO-Net or RTL8125`).
- Last, after the self-tests or `/sbin/init`, `inventory::print` writes the **hardware inventory**
  to the framebuffer and serial, then `BOOT_COMPLETE`. A real desktop has no serial console,
  so this is the diagnostic screen. It is one screen (sized from the console grid) with these
  lines:
  - UTC time and its source.
  - CPU vendor and brand.
  - Online cores vs. the MADT, packages, SMT, L3 domains with V-Cache, and 4/5-level paging.
  - Usable RAM and the GOP mode, format and stride.
  - The root volume (and `/data SOVDATA #N size` when mounted), and the boot medium: for a USB boot,
    the disk found by its GPT GUIDs, its boot partition, which of its `SOVLOGS` record files and
    `SOVDATA` partition are writable (`writes: SOVLOGS #N records + SOVDATA #M only`; nothing else
    on it is) and how many other USB disks there are (read-only).
  - IOMMU state, TPM 2.0 status (`attest::tpm_status`), and AMD-V/VT-x with SME/SEV/SEV-SNP.
    When any DMA was blocked since boot, a `dma faults` line (the total; the fault logs are drained
    here, nothing else drains them in a normal boot) and up to two faults (source, direction,
    address, cause), **`IVMD-covered`** ones first: an AMD-Vi fault whose device and address fall
    in an IVRS IVMD block (`Ivrs::ivmd_for`), the evidence an identity map would be needed.
  - One `usb` line per attached xHCI (its HID keyboards / mice, its hubs and the devices behind
    them, its disks, a count of other devices) and
    one `ethernet` line per attached NIC (driver, chip, MAC, live link: up/down + speed); an
    RTL8125 adds the `bring-up:` facts and its rx/tx/bad/refused counters on a second line, cut
    to the screen width.
  - PCIe: GPU, NVMe, USB (0C:03) and network (02:00/02:80) functions highlighted, the rest
    packed, then bridges whose secondary bus is unassigned or outside ECAM.

  In a normal (non-selftest) build with a USB keyboard attached, `BOOT_COMPLETE` is followed by
  a **live key test** instead of a halt: the BSP stays in the scheduler (`usb::serve_console`,
  where `usb-keeper` and the controllers' interrupts run) and typed keys are echoed on the console,
  never while a sealed session has the input focus (`attest::input_sealed`). Otherwise the BSP
  halts as before.

  The IVRS parser handles several IVHDs (types 0x10/0x11/0x40), IVMD regions (0x20-0x22: logged,
  **not applied**; default deny stays), alias/ACPI-HID/unknown entries and unknown or truncated
  blocks, and logs instead of panicking. No IVMD is ever honoured with an identity map unless a
  real boot shows an `IVMD-covered` fault (a rule change, decided explicitly).
- **Lock order** (kernel; also in `kernel/linux.rs`):
  - Sleeping mutexes (`ophanim_agent::sync::Mutex`: may block, held with interrupts on):
    `KV`, `ACCEL`, `STORAGE`, `GPU`, `ATTEST`, `EXT`, `SNAP`, `ADAPT`, `HV`, `NET`, `DATA`, `USB`. Never taken under any spinlock,
    never from IRQ context, and never held together with `LINUX`. `ATTEST` is never held with any other sleeping
    mutex (the personality reaches it only from jobs and deferred work, `Host::attest`; signing runs
    under it with no spinlock held). `STORAGE` and `GPU` are never nested in each other.
    `KV` is the only one taken *before* another: `KV` before `GPU` or `STORAGE` (one at a time,
    never both: a tier move takes exactly one for one device call). Nothing takes `KV` while
    holding `GPU`, `STORAGE`, `ACCEL` or a spinlock, so the DRM path (which runs under `GPU`)
    reports pressure with atomics + a wake-up only (`kv::gpu_pressure`). `ACCEL` is never held
    with `KV`, `GPU` or `STORAGE` (operands are pinned `KvMem` handles, not the pool).
    `EXT` is never held with another sleeping mutex; `ext-keeper` drops it between fuel slices (and
    blocks), and host calls under it take the registry for one lookup. `SNAP` guards only the
    checkpoint table and is never held with `STORAGE`, `LINUX` or any other lock but the
    registry (an entry is taken out while it is worked on); `snap-keeper` takes `LINUX` (freeze,
    capture, restore) and `STORAGE` (snapshots, subtree restore) one at a time, never both.
    `ADAPT` (the soft-start service: engine, shims, pre-shim checkpoints) is never held with
    `LINUX`, `SNAP`, `STORAGE` or any other sleeping mutex; `adapt-keeper` drops it before it calls
    into the personality or `snap`, and shim calls take it from personality jobs (`LINUX`
    dropped). Under it the registry and `BUS` are taken for short sections only (`virtue_adapt::Reg`):
    no shim, test vector or ML-DSA signature runs under a spinlock.
    `HV` (VM table + hardware) is never held with another sleeping mutex; `hv-keeper` drops it and
    blocks on every guest yield / host interrupt (a spinning guest never starves its CPU), and
    the frame's SVM and IOMMU locks are taken inside frame calls under it. `NET` (the mesh) is
    never held with another sleeping mutex: `net-keeper` collects a round under it, **drops it** to
    run the `power-ext` filter hook (`EXT`) on every packet, then settles the round under it.
    The session DRBG is seeded once at init from `attest`, so `ATTEST` is never taken under
    `NET`. Lane setup / teardown takes `RINGS` then the registry, under `NET` or with it dropped.
    `USB` (the xHCI controllers) is never held with another sleeping mutex but `DATA`: `usb-keeper` services the
    controllers under it, **drops it**, then queues the stamped input, hands it to the personality
    (`LINUX`, nothing else held) and echoes. `DATA` (the `/data` volume) is taken only by personality
    jobs, deferred work and power transitions (`LINUX` dropped), never with `STORAGE` or any other
    sleeping mutex but `USB`, which it takes *after* itself (`DATA` before `USB` before the
    registry); nothing takes `DATA` while holding `USB`; an unlock holds `DATA` across Argon2id
    with `USB` *not* held (taken only around the header reads and the mount). `net-keeper` takes `LINUX` (Ring-3 lane wake-ups) only with
    `NET` dropped; `net.rs`'s `USER_CLAIMS` spinlock is a leaf.
  - `KV` / `ACCEL` / `ATTEST` / `EXT` / `SNAP` / `ADAPT` / `HV` / `NET` before the registry, `BUS`, `RINGS` and
    `SCHED` spinlocks; `kv.rs`'s and `accel.rs`'s
    `WAITERS` spinlocks are leaves (a waiter registers itself, the owner drains the list after
    dropping its mutex, then wakes). `adapt.rs`'s `EVENTS` spinlock is a leaf (`with_linux`
    hands the personality's soft-start events over after `LINUX` drops). `usb.rs`'s `HID_QUEUE`,
    `TAP`, `DISKS`, `LOGS`, `LOG_STATE` and `SYSFS` spinlocks are leaves (`SYSFS`: the
    `/sys/bus/usb` snapshot, rebuilt under `USB`, copied under `LINUX`; log reads and writes clone the
    `Arc<LogDisk>` out of `LOGS` and then take `USB` with no spinlock held; `usb-keeper` pushes with nothing held; `attest-keeper` drains `HID_QUEUE`
    under `ATTEST`).
  - Spinlocks (IRQ-safe, short): `LINUX` before the agent registry before `SCHED`;
    `STORAGE` before `RINGS` / `BUS` before the registry. `SCHED` is a leaf (the tick and the
    GPU's MSI-X handler take it from IRQ context, via `sched::wake`).
  - `STORAGE` before the NVMe `HwDma` space lock (`SpinLock<DmaSpace>`, taken by lane region
    map/unmap and queue memory). Never drop the last `SharedMemory` handle under it:
    `unmap_region` callers keep their own handle, which is dropped after the lock (the frame
    rule: no `SharedMemory` drop under `VM`).
  - A lane's `LaneState` spinlock is a leaf, held only for a field access (server check-out/
    check-in, attach token, closed flag), under `LINUX` or inside `STORAGE`, never across a
    device call or a job. Lane jobs take `STORAGE` or `GPU` with no spinlock held.
  - Frame-internal: `regions` before `VM`, heap before `VM` (see the frame rules).
- Linker script section symbols (`__text_start`, `__text_end`, `__rodata_end`,
  `__kernel_end`) are page-aligned and drive W^X; keep every output section inside them.
- Ring-0 code uses the target's soft-float ABI: **no SSE/AVX in the kernel**.
  x86-64-v3 is verified via CPUID at boot; only its non-SIMD integer extensions
  (popcnt, lzcnt, bmi1/2, movbe, cx16) are enabled for kernel codegen.

## Naming: Aetherion and the Nine-Choir crates
- The project is **Aetherion**, a pure 64-bit bare-metal Rust framekernel for custom operating
  systems. Write "Aetherion" or "the Aetherion kernel"; never "Aetherion Kernel" as a proper noun.
  The project's former name appears nowhere (code, logs, tests, docs, identifiers).
- Kernel crates are named after their rank in the Nine-Choir hierarchy. This workspace holds the
  six Ring-0 ranks; `aetherion-kernel` unites them and is the only crate named after the project:
  1. **Seraphim** `seraph-*`: bare-metal silicon and hardware core (`seraph-frame`, the only
     crate allowed `unsafe`; `seraph-hal`, `seraph-console`, `seraph-hv`, `seraph-nvme`,
     `seraph-gpu`, `seraph-usb`).
  2. **Cherubim** `cherub-*`: memory gates, capabilities, crypto and filesystem truth
     (`cherub-mm`, `cherub-cap`, `cherub-crypto`, `cherub-fs`).
  3. **Thrones / Ophanim** `ophanim-*`: attestation, checkpoints and agent audit
     (`ophanim-attest`, `ophanim-snap`, `ophanim-agent`, which also holds the scheduler).
  4. **Dominions** `dominion-*`: accelerator scheduling, the KV-cache governor, rings and the
     intent bus (`dominion-npu`, `dominion-kv`, `dominion-ring`, `dominion-bus`).
  5. **Virtues** `virtue-*`: ABI personalities, Win32 and soft-start (`virtue-linux`,
     `virtue-win32`, `virtue-adapt`).
  6. **Powers** `power-*`: DMA, extension and network boundary defence (`power-iommu`,
     `power-ext`, `power-net-mesh`).
  A new crate takes the prefix of the rank whose role it has, keeps the framekernel rules
  (rule 1) and is registered in `xtask` (check-unsafe list, `cargo xtask test`).
- No Unix daemon terminology: no `daemon`, no `*d` service names. A kernel service thread is
  `<service>-keeper` with entry function `<service>_keeper` (`attest-keeper`, `ext-keeper`,
  `snap-keeper`, `adapt-keeper`, `hv-keeper`, `net-keeper`, `usb-keeper`) or a role name
  (`kv-governor`, `accel`). A Ring-3 network program is a "user-space network service".
- Ring-3 interfaces of our own carry the project name: `/dev/aetherion-bus`, `/dev/aetherion-net`,
  `/dev/aetherion-attest`, `/dev/aetherion-logs`, `/dev/aetherion-inet`, `/dev/aetherion-data`,
  `PR_AETHERION_CAPS`, `docs/abi/aetherion-*.md`. Standard Linux
  interfaces (`/dev/dri`, `/dev/ntsync`, `/dev/input`, `/proc`, `/sys`, `/sbin/init`, syscall
  numbers) keep their Linux names.
- Format identifiers follow the same names and are part of the on-disk / wire / crypto format:
  the AetherionFS superblock magic `AETHERFS` and `aetherion-fs 2026-12 ...` contexts (format 3:
  the lock header magic `PLK1`, the Argon2id associated data and the key / wrap / MAC labels), signing
  contexts `ophanim-attest/quote/v1`, `ophanim-attest/hid/v1`, `virtue-adapt/bundle/v1`, the
  `aetherion ...` / `<crate> ...` key-derivation and DRBG labels, the PCR 8 event name and PCR 10
  statements, the Wasm host-import module `aetherion`, the hypervisor CPUID signature
  `AetherionHV\0` (leaf 0x4000_0000) and vendor `AetherionCPU` (leaf 0), statfs `f_type`
  `AETH`. Changing one is a format break (a major version): update its host-test vectors
  (OpenSSL interop: `cherub-crypto/testdata/README`) in the same change.

## Layout
```
crates/seraph-frame     unsafe TCB: Limine requests (+ the boot medium's GPT GUIDs) + _start, per-CPU
                        GDT/TSS/IST + GS (smp, AP entry, cross-CPU calls, TLB shootdown), IDT + entry stubs, trap/IRQ dispatch, local APIC
                        (x2APIC or the xAPIC MMIO fallback: timer, IPIs), I/O APIC masking, PM timer,
                        ACPI table walker (+ the DSDT), MMIO claims (+ the frame-internal xAPIC page claim),
                        PCI ECAM + MSI/MSI-X/BAR mapping + ASPM off, IOMMU engine (VT-d + queued invalidation, AMD-Vi, IVRS DMA aliases, AMD-Vi interrupt remapping), guard-paged
                        stacks, frame ownership (mem), 4/5-level paging, heap arena + GlobalAlloc,
                        context switch (task), Ring 3 entry/exit + SYSCALL/SYSRET (user), shared
                        memory (shm), machine power (power: reset register / 0xCF9 / 8042 / triple
                        fault, ACPI S5, stop every CPU), user address spaces, signal frames + Syscall
                        User Dispatch
                        (signal), framebuffer mapping (+ from_static views), COM1, CPU regs (+ vendor,
                        AMD memory encryption), CMOS RTC (rtc), HPET probe, hardware virtualization (svm:
                        EFER.SVME, VMCB, nested page tables, VMRUN; vmx: VT-x detection + VMCS/EPT
                        structures only), selftest (incl. the Ring-3 test program)
crates/seraph-hal       safe device services: framebuffer console + font (integer-scaled 2x/3x on
                        >= 3200x1600 / 6400x3200 modes, any stride, BGRX/RGBX), ACPI parsers (MADT, MCFG,
                        DMAR, IVRS incl. IVMD, FADT incl. century/RTC-absent/reset support, DSDT
                        `\_S5_` scan, HPET), CPUID topology +
                        cache domains (cache_sharers: Linux's shared_cpu_list), timer calibration (RefClock: PM timer, HPET), rtc.rs (CMOS
                        decode: BCD/binary, 12/24 h, century, DateTime <-> Unix seconds), hpet.rs,
                        inventory.rs (device kinds, vendor names, compact PCI lines, bridge checks),
                        gpt.rs (GUID Partition Table, read-only: protective MBR, header + entry CRC32,
                        geometry, overlaps, backup header checked / used when the primary is bad;
                        `find_boot_disk` by GPT disk + partition GUID, refusing clones), fat.rs (FAT32
                        reader: spec cluster-count rule, mirrored FATs, root-directory record files that are
                        preallocated (exact chains, block-multiple sizes), cross-links refuse the volume),
                        logpart.rs (`plan`: the `SOVLOGS` partition's record files as disk-LBA extents,
                        checked inside its data area and outside every other partition), datapart.rs
                        (`plan`: the one `SOVDATA` partition of the Aetherion data type as whole 4 KiB
                        blocks over disk LBAs, inside the usable range, outside every other partition),
                        PCI enumeration, hid.rs (HidSource trait, monotonic TSC Stamper (`tick` is the
                        shared clamp: HID stamps and mesh frame timestamps), `poll_timed` (sources that
                        queue input report each event's arrival TSC: USB), SimulatedHid:
                        the deterministic keyboard/mouse/controller player under QEMU) (host-tested)
crates/power-iommu      safe DMA-firewall policy: firewall state, IOVA allocator, DmaSpace, fault text
crates/cherub-mm        safe memory policy: memory-map validation, lock-free bitmap frame allocator
                        (4K/2M/1G aligned, FrameSource), kernel heap policy (slabs + page runs)
crates/cherub-cap       safe object capabilities: generation-tagged CapIds, attenuating derivation,
                        cascading revocation across tables, sub-objects derived across tables
                        (`derive_object_to`: GRANT needed; directory scopes) (host-tested)
crates/ophanim-agent    safe processes/threads/agents: budgets, hash-chained audit ring, Registry
                        (capability-mediated); scheduler (sched.rs): one IRQ-safe lock, per-CPU run
                        queues + a never-queued home context per CPU, pinned or floating threads (idle
                        CPUs steal floating ones), block/wake with no lost wake-ups, `interrupt` (wake,
                        or the wake IPI to the CPU running it: asynchronous signals), deadlines woken by
                        the tick; CPU-time accounting (acct.rs): TSC nanoseconds charged at every
                        switch-in (thread on-CPU time, Ring-3 time measured around user::run, per-CPU
                        idle from the hlt in wait_for_work / the AP idle hook, system = the rest),
                        context switches, Linux fixed-point load averages every 5 s; user.rs: Ring-3 threads (UserHandler personality: syscall/fault/
                        preempted -> Step::{Resume, Block, Wait, Yield, Exit}; a blocked call is
                        dispatched again after the wake-up), preempted by the timer and the wake IPI;
                        sync.rs: sleeping Mutex (contenders block in the scheduler; the waiter queue
                        is freed whenever it empties, so a first contention leaves no heap block);
                        objects include
                        Object::Volume/VolumeDir (a directory scope: `Registry::derive_scope`)/File/
                        Ring/Namespace/Intent and Object::Gpu (READ open/query,
                        WRITE buffers/framebuffers/mode set/flush lanes, EXECUTE 3D), Object::NtSync,
                        Object::BlockLane, Object::KvPool (READ status/read, WRITE alloc/write/free,
                        EXECUTE evict/restore), Object::Accel (READ results, EXECUTE submit),
                        Object::ExtRuntime/ExtHost/Extension, Object::Snap/Checkpoint,
                        Object::Hypervisor/Vm/PciDevice, Object::Net/NetPolicy/Stream and
                        Object::WxCompat (the Ring-3 W^X opt-in, PUI-42);
                        budgets: CPU slices, tokens, RAM, spawns, VramBytes, AccelMicros (Budget::new
                        leaves the last two at 0; Budget::with sets them); ntsync.rs: NT semaphores/
                        mutexes (owner, abandonment)/events with atomic wait-any/wait-all queues;
                        cores.rs: gaming-core policy (plan whole cores on one L3 domain, V-Cache first,
                        never CPU 0; admits/migrate_target/foreground_target/keeps); sched.rs also has
                        EDF urgency (set_urgency) and reservations (reserve_cores/set_foreground/
                        release_cores/gaming_stats) (host-tested)
crates/dominion-ring    safe zero-copy rings over shared memory: cache-line-padded SPSC + Vyukov MPSC
                        queues (acquire/release, free-running u64 indices, peer indices validated ->
                        Corrupt), io_uring-style Sqe(4 words)/Cqe(2 words), IoRing (SQ + optional CQ)
                        as capability object Object::Ring: Submit=WRITE, Reap=READ, Serve=EXECUTE,
                        attach_user=READ|WRITE; exclusive roles, epoch revocation, owner-only destroy,
                        audited (host-tested)
crates/dominion-bus     safe typed intent bus: dotted schemas (<=16 typed fields), namespaces
                        (Object::Namespace, WRITE registers), intents (Object::Intent: EXECUTE invokes,
                        READ listens), in-place validated wire format, one SPSC ring pair + arena per
                        connection, audit of every send/refusal/handling; admit/handled/retire =
                        brokered calls for Ring 3 (the personality queues them) (host-tested)
crates/seraph-gpu       safe GPU stack (host-tested): VirtIO-GPU 1.x protocol encode/decode (2D + 3D command
                        set), split virtqueue (one page, chain bookkeeping, bogus completions refused),
                        VirtioGpu driver generic over Transport/Dma/Platform/InterruptRouter (feature
                        negotiation requires VERSION_1 + ACCESS_PLATFORM, one controlq command in flight,
                        MSI-X or polling waits, timeouts break the device); kms.rs = device-agnostic
                        GpuDevice/RenderQueue traits + the DRM/KMS core (clients, master, dumb buffers,
                        framebuffers, CRTC/encoder/connector, capability rights, master_owner, buffer
                        bytes; GpuDevice::map_window/unmap_window/window_pages = pinned device-visible
                        windows for dominion-kv's hot tier; page_flip / vblank_hz; DeviceInfo::fixed_mode
                        = only the native mode; outputs = connectors + modes for /sys/class/drm); soft.rs = in-memory GpuDevice; gop.rs = GopGpu, the
                        simpledrm-style GOP framebuffer device; hw.rs binds frame virtio + IOMMU
                        DmaSpace + MSI-X (PciGpu)
crates/seraph-nvme      safe NVMe driver: spec encoding, admin + per-CPU I/O queue pairs (phase tags, PRP
                        lists, timeouts), Identify/Read/Write/Flush, shutdown; generic over Registers/
                        DmaMemory/InterruptRouter (host-tested against a simulated controller); hw.rs binds
                        BAR0 MmioRegion + IOMMU DmaSpace + frame MSI-X; direct.rs = zero-copy DirectRegion
                        (shared pages at contiguous IOVAs + an r-- PRP table page, <= 512 pages) and
                        submit_direct (batches of depth-1 commands, one doorbell per batch)
crates/cherub-fs        safe AetherionFS: pure-Rust BLAKE3 (hash/keyed/derive_key), CoW Merkle B+tree (digest-
                        carrying pointers, verify on every read), content-addressed deduplicated extents,
                        A/B superblocks, O(1) snapshots + rollback, mark-and-sweep GC, content-bound MAC'd
                        xattrs; rename (noreplace / exchange, no directory into itself); symbolic links
                        (kind 3, target inline in `LINK` records, `FEATURE_SYMLINK`; `walk`: Linux's
                        component-by-component resolution, mount points, `Loop` after 40); hard links
                        (`link`: `NLINK` records, `FEATURE_HARDLINK`, a file goes with its last name);
                        orphans (`unlink_with` / `rename_with`: a file whose last name goes while
                        `held` keeps its records, `nlink` 0, until `release`; in memory only, a mount
                        sweeps unnamed objects a crash left; rollback / restore_subtree reconcile;
                        the service holds an object while any `Object::File` capability names it,
                        `Volume::reopen` mints a second one by object, `close` / `sync` release);
                        restore_subtree (rewind one directory from a snapshot; names outside it kept,
                        `CrossLinked` rather than change a file an outside name shows) + tree_digest
                        (content digest of a directory, depth <= MAX_TREE_DEPTH); per-inode permission
                        bits (`set_mode`; `u16` with `MODE_SET` in what were the inode's zero padding
                        bytes, so old images read "unset"; not in the content digests); wall-clock
                        mtimes (`set_clock`, `set_mtime`; `FEATURE_MTIME`: an inode carries a trailing
                        `u64 mtime` only when it is non-zero, and a superblock with features is format
                        version 2, which v4.1 readers refuse; not in the content digests); crypt.rs =
                        encryption at rest (`FEATURE_ENCRYPTED`, format version 3: a random volume key
                        wrapped in a `PLK1` lock header in every superblock (Argon2id KEK, ChaCha20 wrap,
                        keyed-BLAKE3 MAC over cost/salt/UUID), per-block ChaCha20 under a synthetic nonce
                        (tag = keyed BLAKE3 of the plaintext), 64-byte wide pointers carrying tag + keyed
                        BLAKE3 MAC of (block, len, level, tag, ciphertext) checked before decrypting,
                        MAC'd superblocks, dedup + file digests by tag (per volume), `format_encrypted` /
                        `lock_headers` / `unlock` / `mount_unlocked`; `mount` answers `Locked`); service.rs =
                        Object::Volume/Object::File capabilities + file.* intents, directory-scoped
                        `Object::VolumeDir` checked by object (`AetherionFs::beneath`, `Volume::check`);
                        MemDisk with write cache +
                        power-loss model (host-tested)
crates/virtue-linux     safe Linux x86-64 personality (host-tested): ELF64 loader (static, static-pie, PIE +
                        PT_INTERP interpreter, strict W^X, no overlap, programs up to 1 GiB measured whole and
                        paged in on demand), SysV initial stack (argc/argv/envp/auxv), VMAs over a UserSpace
                        (demand paging, file-backed pieces filled by jobs (fill.rs), clean vs. private pages,
                        brk/mmap/munmap/mprotect/mremap, PROT_NONE parking, fork copy, exact
                        page accounting), processes = agents holding an attenuated volume cap, threads,
                        fds/pipes/epoll/poll, futexes (incl. FUTEX_WAKE_OP over the frame's user-atomic
                        RMW; futex.rs = the wait queues, keyed by (address space, address) or, for a
                        shared futex in shared memory, by (memory id, offset): processes meet there;
                        replaced by a fresh map whenever the last queue goes: a BTreeMap keeps its
                        root node, so a first contention would stay a heap block), clone/fork/vfork/
                        execve/wait4/waitid, /proc /sys /dev,
                        CPU time from Host::{thread_time, cpu_times, load} (getrusage self/children/
                        thread, times, CLOCK_{PROCESS,THREAD}_CPUTIME_ID, /proc/stat cpu = sum of cpuN
                        with irq/softirq/steal 0, /proc/<pid>/stat 14-17, /proc/loadavg; a reaped
                        child's time moves to the parent's children total at wait4),
                        ~145 syscalls; eventfd.rs (eventfd + timerfd: a counter, timers counted on
                        demand from the personality's clock); waitq.rs (Waitq: a readiness source's
                        blocked threads + read/write edge counters); epoll.rs (interest keyed by
                        (fd, description), wake-ups on ctl, EPOLLET edges, ONESHOT, EXCLUSIVE); signals.rs (rt_sigaction/procmask/sigaltstack/rt_sigreturn, SUD
                        prctl, CPU exceptions -> Linux fault signals + si_code), asig.rs (asynchronous
                        signals: pending queues, kill/tgkill/SIGCHLD/SIGWINCH, delivery on return to
                        Ring 3, EINTR / SA_RESTART, rt_sigsuspend/rt_sigpending/rt_sigtimedwait), landlock.rs
                        (Landlock ABI 3 + directory scopes over Object::VolumeDir), ntsync.rs (/dev/ntsync), lanes.rs (block + GPU bypass lanes over
                        dominion-ring), snap.rs (freeze/park threads, capture, restore, fork from a
                        checkpoint), win32.rs (native Win32 fast paths: WIN32_IMPORT / WIN32_CALL syscalls
                        into virtue-win32, LxEnv, soft-start blocking + sandbox containment +
                        AdaptEvents, Win32 state in checkpoints), unix.rs (AF_UNIX stream/datagram,
                        SCM_RIGHTS), inet.rs (AF_INET loopback TCP/UDP on unix.rs's queues: ports,
                        ephemeral binds, non-blocking connect, options), inetp.rs (/dev/aetherion-inet: the
                        Ring-3 network provider, per-socket byte rings, events/commands), kmsg.rs
                        (/dev/kmsg + syslog over the kernel's record log), locks.rs (POSIX + OFD record
                        locks: F_GETLK/F_SETLK/F_SETLKW), shm.rs (memfd, MAP_SHARED file caches + write-back), input.rs (evdev
                        + the console terminal), keymap.rs (console sequences for cursor/edit/function keys,
                        Alt as ESC, DECCKM from the console output), tty.rs (the line discipline, controlling terminals,
                        setsid/getsid/TIOCSCTTY, process groups: setpgid/getpgid, kill to a group /
                        everyone), pty.rs (/dev/ptmx + /dev/pts/N), netdev.rs (/dev/aetherion-net Ring-3 stream + raw lanes, NIC_INFO, policy ioctls),
                        bus.rs (/dev/aetherion-bus: record wire format, BusJob/BusHost = the kernel
                        side, BusState = descriptors, served intents, calls), caps.rs (PR_AETHERION_CAPS:
                        LIST/RESTRICT/child scopes), dirsnap.rs ('P' directory-snapshot ioctls),
                        power.rs (reboot), datadev.rs (/dev/aetherion-data: status read, UNLOCK write
                        as a job, `Passphrase` wiped on drop, kind-14 EXECUTE, `data_locked`), logs.rs
                        (/dev/aetherion-logs: the boot stick's record files,
                        in place only, Object::Logs-gated jobs), tests_data.rs (`/data`: routing,
                        EXDEV, DATA_OBJ, kind 14, Landlock), sysfs.rs (/sys hardware inventory + /proc/cpuinfo: Inventory,
                        CPUID decoding with Ring-3-unusable flags masked); Linux<S>::syscall is the
                        dispatcher, Host is the kernel side
crates/dominion-npu     safe unified accelerator scheduler (host-tested): device-agnostic Accelerator trait
                        (kind NPU/GPU/CPU, cost model, engines, start/poll/next_event), Op::{Gemv, Present},
                        TensorMemory operands, software int8 GEMV; soft.rs = SoftDevice (modelled clock: the
                        simulated NPU under QEMU); unified.rs = Unified: exact non-preemptive EDF admission
                        per device, cheapest feasible placement (ties NPU < GPU < CPU), best-effort jobs
                        behind admitted ones, AccelMicros charged up front + refunds settled later,
                        per-agent results, cancel_agent
crates/dominion-kv      safe KV-cache page pool (host-tested): pool.rs = KvManager over Tiers (hot/warm/cold)
                        + Accounting (Registry: hot -> VramBytes, warm -> MemoryBytes): pools per agent,
                        allocations (<= 512 pages), first-fit cold extents, all-or-nothing tier moves,
                        keyed BLAKE3 per cold page (bound to alloc, epoch, page), rebalance (vacate hot LRU
                        first, flush warm overflow to cold, restore MRU first), pins, parking; service.rs =
                        kv.status / kv.evict / kv.restore intents (capability-gated, audited)
crates/cherub-crypto    safe no_std crypto, zero dependencies (host-tested, OpenSSL 3.5 interop vectors in
                        testdata/): BLAKE3 (moved from cherub-fs, re-exported there), Keccak/SHA3/SHAKE,
                        SHA-256, ML-KEM-768 (FIPS 203: keygen/encaps/decaps, implicit rejection), ML-DSA-65
                        (FIPS 204: keygen/sign/verify, contexts, hedged signing), EntropyPool (RDRAND/jitter/
                        TPM, SHAKE256) + Drbg (ratcheting), ct_eq/ct_select; secret.rs = `Wipe` + `Secret<T>`
                        (zero-on-drop wrapper, `Key32`; Keccak state, Drbg key, ML-KEM decapsulation and
                        ML-DSA secret keys and their intermediates wiped on drop); chacha20.rs (RFC 8439
                        block function + keystream XOR), blake2b.rs (RFC 7693, keyed, 1..=64-byte digests),
                        argon2.rs (Argon2id v0x13, RFC 9106: H', BlaMka, data-independent first half pass,
                        fallible memory (`Error::Memory`, never a panic), a `between` callback after every
                        segment, memory + intermediates wiped), all integer-only (no SSE: kernel-usable)
crates/ophanim-attest   safe attestation (host-tested): pcr.rs = software PCR bank (SHA-256, PCRs 8-11) +
                        measurement log (IMA-style templates, PCL1 encoding, replay); quote.rs = PCQ1 quotes
                        (nonce, boot id, AK fingerprint, PCRs + digest, log length/digest, SecurityState, TSC,
                        session claim, optional ML-KEM ciphertext) signed with ML-DSA-65, verify order
                        WrongKey/BadSignature/WrongNonce/Inconsistent; hid.rs = PHB1 signed input batches
                        (hash chain, sequence numbers, monotonic TSC) + HidVerifier; tpm.rs = TPM 2.0 command
                        driver over TpmRegs (CRB + FIFO/TIS, Startup, GetRandom, PCR_Extend/Read, NV define/
                        read/write, machine_seed) + sim::SimTpm; attestor.rs = Attestor (measure, quote,
                        verify, sessions = sealed enclaves with their own ML-DSA keys, HID routing to the
                        focused session); service.rs = attest.* intents (feature `service`, default on)
crates/power-ext        safe Wasm extensions in Ring 0 (host-tested): reader/module/validate = binary parser +
                        verifier of the MVP integer subset (no floats, tables, SIMD; operand/control stack
                        type checking, limits) lowering bodies to flat ops; exec.rs = resumable fuel-metered
                        interpreter (explicit value/call stacks, bounds-checked linear memory, deterministic
                        OutOfFuel); host.rs = Host trait + import classes (LOG, CLOCK, TELEMETRY, RANDOM),
                        re-authorized per call; runtime.rs = Runtime (load with start function, begin/step
                        slices, busy while paused, hooks: filter fail closed, telemetry fail open);
                        build.rs = ModuleBuilder + samples; service.rs = ext.* intents (ExtRuntime / ExtHost /
                        Extension capabilities, audited)
crates/ophanim-snap     safe process checkpoints (host-tested): image.rs = Checkpoint (thread context images,
                        restart syscall, areas, private pages in a PageStore, handles, personality state,
                        AetherionFS snapshot + scope digest), keyed BLAKE3 seal/verify (per-page digests bound to
                        id/address/protection + a manifest MAC), bounds-checked to_bytes/from_bytes; wire.rs =
                        Writer/Reader; service.rs = snap.* intents (Snap / Checkpoint capabilities, audited) +
                        the Table of live checkpoints (budget charge, sweep on revocation)
crates/virtue-win32     safe clean-room Win32/NT hot paths (host-tested): names.rs (strict DLL/symbol/hint/NT
                        path validation), nt.rs (NTSTATUS, access masks, page protections), registry.rs =
                        Win32Registry (symbol table of natives + promoted shims: Binding::{Native, Shim, Missing,
                        Unavailable}), handles.rs (handle table: each handle a capability derived from the
                        process's NT-sync / volume / GPU capability), process.rs = Win32Process (imports,
                        dispatch, NtCreateEvent/SetEvent/Wait*/Release* over the NT-sync engine, QPC/QPF
                        (10 MHz, TSC), NtAllocate/Free/ProtectVirtualMemory with W^X, NtCreateFile/Read/Write
                        over AetherionFS, DxgiPresent/Submit over GPU lanes, MissingSymbol traps), env.rs = Env
                        (the host side: memory, waits, files, lanes, shims)
crates/virtue-adapt     safe "Virtue" soft-start (host-tested): engine.rs = Engine (one case per process: checkpoint
                        -> notify -> bind on trial -> promote / roll back, attempts, windows, queued symbols ->
                        Actions), shim.rs = Shims (fuel-metered Wasm shims in their own power-ext Runtime, no
                        imports, verified against signature test vectors in a throw-away instance; registered
                        safe-Rust NativeShims), bundle.rs = Bundle (canonical PCSB body, custom sections
                        stripped) + Forbidden (identifier scan, ASCII + UTF-16) + SignedBundle (BLAKE3 digest,
                        fresh ML-DSA-65 key per bundle); service.rs = adapt.* intents + Adapt (audited,
                        capability-gated, outbox); Reg = registry access in short sections
crates/seraph-hv        safe Type-1 hypervisor (host-tested): mem.rs = GuestMemory (r--/rw-/r-x RAM regions,
                        never rwx, below 4 GiB, MMIO windows trap and forward, nested-table plan); x86.rs =
                        deterministic transactional interpreter of a 32-bit protected-mode subset (the
                        emulated vCPU *and* the exit decoder); exit.rs = backend-neutral exits from AMD-V
                        #VMEXIT codes / VT-x exit reasons; vcpu.rs = VcpuBackend (Emulated); vm.rs = Vm
                        lifecycle, handle_vmexit (decoded instruction checked against the reported exit),
                        VFIO-style assign/release; hw.rs = SVM backend over frame::svm + IOMMU-confined
                        PCIe function; service.rs = hv.create/hv.run/hv.destroy + the VM Table; guest.rs =
                        tiny guest assembler + sample guests
crates/power-net-mesh   safe streaming mesh (host-tested against sim.rs: a simulated VirtIO-Net + IOMMU model,
                        and rtl_tests.rs: a mock RTL8125 register file with MAC-OCP / PHY-OCP spaces over the
                        same DMA model, incl. a dirty-firmware 8125D: OOB on, RSS on, PHY powered down,
                        autoneg off, a dead PHY, stuck FIFOs):
                        nic.rs = NicDriver (the mesh is generic over it: MAC, IRQ vectors, post_slot /
                        poll_rx / poll_tx / send, Link, quiesce) + DriverStats/RxDone/Link;
                        virtio_net.rs = VirtIO-Net 1.x driver (VERSION_1 + ACCESS_PLATFORM required, rxq 0 /
                        txq 1, one MSI-X entry each, fixed per-head tables); rtl8125.rs = Realtek RTL8125
                        2.5GbE driver over `Regs`, bring-up transcribed from Linux r8169 per `Variant`
                        (8125A/B/D/CP/BP; unknown XIDs driven as the 8125D): firmware take-over (OOB/DASH
                        cleared, RSS + multi-queue off, legacy TX descriptors, chip ASPM/CLKREQ off), RXDV
                        gate + FIFO drain, clock-bounded soft reset, MAC-OCP (0xB0) and PHY-OCP (0xB8)
                        access, PHY woken from power-down with 10/100/1000/2.5G + pause advertised and
                        autoneg restarted only when needed (`BringUp` reports each step and every timeout:
                        nothing a dirty firmware leaves behind is fatal), MAC from the backup register /
                        IDR / fallback, 256-entry 64-bit RX/TX descriptor rings with EOR, fixed per-slot
                        tables, zero-copy RX into receive-area slots, copy-once TX padded to 60 bytes,
                        PHYstatus link 10/100/1000/2500, MSI-X or MSI); virtqueue.rs; proto.rs = Ethernet/
                        IPv4/UDP build + strict parse, `classify` (raw frames: ARP, unfragmented IPv4
                        TCP/UDP/ICMP; everything else Refused); policy.rs = telemetry blackhole rule table
                        (first match, 5 built-in rules; `add_user`/`remove_user`: Ring-3 block rules, <= 32);
                        stream.rs = PCM1 frames (TSC-stamped, sequenced) + Session (ML-KEM-768
                        handshake in-band, optional PSK, keyed-BLAKE3 encrypt-then-MAC, replay/clock/downgrade
                        checks); lane.rs = bypass-lane protocol over dominion-ring (OP_SEND/OP_RECYCLE, slot
                        layouts, `decode_raw`); mesh.rs = Mesh (NICs + receive areas, streams + lanes, raw
                        lanes (`open_raw`, one per NIC, beside a PCM1 receiver; `set_ipv4`), collect/filter/
                        settle pipeline); service.rs = net.status/net.policy/net.stream + stream Table; hw.rs = frame
                        binding (virtio windows, RTL8125 register BAR, IOMMU DmaSpace, MSI-X / MSI
                        router, HwNic = either driver)
crates/seraph-usb       safe USB stack (host-tested against sim.rs: a simulated xHCI with keyboards, mice,
                        full/high/super-speed hubs (nested, Single-/Multi-TT, each port's status, power, reset
                        and changes), a combo receiver and Bulk-Only SCSI disks (stalled data stages, bad /
                        mismatched / phase-error CSWs, stalled status, short reads, a silent disk, spurious
                        completions after a short packet) behind an IOMMU model that refuses a
                        slot context whose route string, speed or TT does not match the tree): spec.rs = xHCI
                        registers, TRBs, contexts (32/64-byte; ctx::Slot = every slot-context field), USB
                        descriptors (config walk -> HID boot interfaces + HID report interfaces with their
                        report descriptor length, SS companions, the hub interface + its Multi-TT alternate,
                        the first Bulk-Only storage interface's bulk IN + OUT),
                        hub class (hub descriptor 0x29, port status/change bits, features);
                        report.rs = bounded HID report-descriptor parser (short items, report IDs, array
                        and variable fields; only the Consumer keys below and a mouse's pointer report are
                        kept: `parse_mouse` = buttons 1..3 + relative X / Y / wheel at any bit offset and
                        width, after a report ID); ring.rs = producer rings (Link TRB + toggle cycle) and the event ring
                        (one-segment ERST, consumer cycle state, ERDP | EHB); xhci.rs = Xhci (USB Legacy
                        Support handoff + SMIs off, halt/HCRST/CNR, scratchpads, DCBAA, command ring,
                        interrupter 0, Supported Protocol ports, USB2 port reset / USB3 warm reset, Enable
                        Slot / Address Device / Evaluate Context / Configure Endpoint, GET_DESCRIPTOR +
                        strings (manufacturer + product; never the serial), `Listing` (the descriptor fields
                        Linux's sysfs shows, interfaces of the first configuration), Linux's per-bus
                        `devnum` (next-fit 2..=127), `generation` (moves on every record added, set up or
                        removed), `Info::linux_port` (Linux's USB2 / USB3 root-hub port numbers),
                        SET_CONFIGURATION, SET_PROTOCOL (boot; report for a mouse with a pointer
                        report), SET_IDLE, Normal TRBs IOC|ISP, halted
                        endpoint reset + Set TR Dequeue, hot plug, every wait bounded, a timed-out command
                        marks the controller broken; USB 2.0 hubs: Topo = root port + route string, TT
                        propagation, hub bring-up, port power/reset/debounce, status-change endpoint,
                        deepest-first teardown); hid.rs = boot keyboard diff -> Linux key codes (Linux's
                        full hid_keyboard table: F13..F24, Menu, keypad extras, LANG keys) + US ASCII echo,
                        Consumer reports -> the six media keys + KEY_ASSISTANT, mouse (boot layout or its
                        report descriptor's `MouseMap`) -> buttons / REL_X / REL_Y / wheel; msc.rs = Bulk-Only
                        Transport + SCSI encodings (CBW/CSW, INQUIRY, TEST UNIT READY, REQUEST SENSE, READ
                        CAPACITY(10/16), READ(10/16), WRITE(10/16), SYNCHRONIZE CACHE(10)); xhci.rs
                        `Config::storage` sets disks up (bulk endpoints, Get Max LUN, LUN 0 readiness +
                        capacity) and `read_blocks` reads them through 16 fixed buffer pages, one chained TD
                        per data stage (a stall is cleared, anything worse gives the disk up: endpoints
                        stopped); `WriteWindow` (one disk + sorted disjoint extents) is the only way to
                        write: `write_blocks` / `sync_cache` refuse anything outside one extent before a
                        command (`NotWritable`, counted); hw.rs = frame binding
                        (BAR 0, IOMMU DmaSpace below 4 GiB, MSI-X entry 0 or MSI)
crates/seraph-console   safe lock-free MPSC crash ring buffer + non-blocking drain pipe; kmsg.rs = RecordLog
                        (the drain-token holder cuts console output into records: seq, usec, level, text
                        without colour escapes; seqlock-style lock-free readers; oldest dropped first)
crates/aetherion-kernel safe kernel core: kmain, platform bring-up (+ wall clock: init_rtc/realtime_ns/utc_now),
                        inventory.rs (the boot-time hardware inventory screen), IPC objects (ipc.rs), storage
                        (storage.rs: NVMe attach, NvmeDisk block device, volume service; data.rs: the persistent
                        `/data` volume on the boot stick's SOVDATA window, DATA sleeping mutex), trap policy (red register dump),
                        panic, selftests (selftest.rs; SMP/IOMMU in hwtest.rs, ring/bus in ipctest.rs,
                        Ring 3 in usertest.rs, NVMe/AetherionFS in storagetest.rs, Linux in linuxtest.rs,
                        Windows primitives in wintest.rs, bare-metal bring-up in bringuptest.rs; NvmeLanes
                        in storage.rs),
                        linux.rs (KSpace = frame AddressSpace + mm frames, KernelHost incl. power + net
                        lanes, LINUX lock, one floating scheduler thread per Linux thread; selftest
                        desktoptest.rs: desktop + reboot), gpu.rs (boot GPU: KGpu = VirtIO or the GOP
                        fallback, GPU sleeping mutex, MSI-X wake-ups, GOP_ACTIVE; selftest gputest.rs), kv.rs (KV sleeping mutex: KvManager on the
                        GPU window / DDR / NVMe ns3 tiers, kv.* intents, the gaming pressure governor, the
                        agent API), accel.rs (ACCEL sleeping mutex: Unified scheduler + executor thread;
                        selftest kvtest.rs), attest.rs (ATTEST sleeping mutex: TPM over MmioRegion, entropy,
                        machine key, boot measurements, attest.* intents + outbox, attest-keeper thread: intents +
                        HID polling; selftest attesttest.rs), ext.rs (EXT sleeping mutex: Wasm runtime, ext.*
                        intents, ext-keeper thread running invocations in blocking fuel slices, filter/observe
                        hooks; selftest exttest.rs), snap.rs (SNAP sleeping mutex: checkpoint table, snap.*
                        intents, snap-keeper thread, frame-backed PageStore; selftest snaptest.rs), adapt.rs (ADAPT
                        sleeping mutex: soft-start service, adapt.* intents, adapt-keeper thread performing engine
                        actions through snap + the personality, shim calls for personality jobs, NATIVES;
                        selftest adapttest.rs), hv.rs (HV sleeping mutex: SVM bring-up, VM table, hv.*
                        intents, hv-keeper thread, passthrough candidates; selftest hvtest.rs), net.rs (NET
                        sleeping mutex: NIC attach, Mesh, net.* intents, net-keeper thread running the data plane
                        in collect/hook/settle rounds, lane setup, Ring-3 lanes + policy edits; selftests
                        meshtest.rs, nettest.rs), usb.rs (USB
                        sleeping mutex: xHCI attach, usb-keeper thread, HID_QUEUE for attest's UsbHid source,
                        console echo / live key test; selftests usbtest.rs, hubtest.rs), linker.ld
user/linux-test         static musl multi-call test program (init, sh, setsid, family, suite, cputime, drm, game, enclave, intruder,
                        desktop, hub, sysinfo, usb, logs, data, unlock, tools); not a workspace member; depends on Smithay's `drm` crate (safe DRM/KMS
                        bindings) for `lxtest drm` and `lxtest game MS` (DRM master, 3 full-screen buffers,
                        render + logic threads: the foreground workload of the kv self-test), and on the
                        workspace's ophanim-attest (no `service`) + cherub-crypto by path for `lxtest
                        enclave` (seals itself, verifies its quote, KEM secret and signed input in Ring 3)
                        and `lxtest intruder PID` (every attempt on the enclave must be refused); `lxtest snap
                        DIR CTL` is the live-checkpoint subject (memory, a sleeping TLS thread, files, an
                        open descriptor; mutate/verify on command); `lxtest desktop` (dynamic PIE, AF_UNIX +
                        SCM_RIGHTS via `unix-peer`/`unix-client` children, rename/renameat2, DRM page flips +
                        vblank through epoll, evdev + the terminal), `lxtest hub` (its evdev + terminal and
                        Ctrl+C / Ctrl+D checks alone, for the hub self-test) and `lxtest reboot`; also depends on
                        rustix (already drm's dependency) for safe sendmsg/recvmsg ancillary data, memfd
                        seals, renameat2, epoll, termios, reboot
user/musl-dyn           real-musl dynamic loading test (safe std Rust, no dependencies): a dynamic PIE linked
                        against the host's musl libc.so (`-crt-static`, `-Z build-std` with LLVM libunwind so
                        nothing but libc.so is needed), run through the real ld-musl; checks its load addresses,
                        TLS in 9 threads, catch_unwind, files, a dynamic child, and ld-musl run as the program
user/nt-test            static musl Ring-3 test of the Windows primitives (ntsync stress, SUD -> SIGSYS ->
                        rt_sigreturn, per-thread GS TEBs, block + GPU lanes, `adapt DIR`: native Win32 fast
                        paths + a game loop calling a missing XInput symbol, `shared`: MAP_SHARED file +
                        memfd coherence across processes and write-back, `grab`: EVIOCGRAB keeps typed
                        keys, ^C and ^D from the console terminal, `net`: a hand-rolled DHCP/ARP/DNS/TCP
                        client on a /dev/aetherion-net raw lane (src/net.rs, safe) + the policy ioctls,
                        `net ro`: the refusals, `provider`: the same stack as the /dev/aetherion-inet
                        provider carrying an `inet-remote` child's std TcpStream/UdpSocket to slirp and a
                        reader child refused (src/net/provider.rs, safe), `links`: symbolic and hard links
                        (src/links.rs, safe), `wait`: `waitid` reaping spawned and forked children as a
                        shell does (src/wait.rs, safe), `locks`: record locks across processes as SQLite's WAL index takes them
                        (src/locks.rs, safe), `wow64` (PUI-41): 32-bit code copied to a fixed
                        page below 4 GiB, entered by a far return to 0x23: `int $0x80` getpid +
                        set_thread_area, FS from the TLS slot and GS from LDT entry 0 held across ~20
                        preemptions, `ud2` / compat `SYSCALL` / `SYSENTER` as signals with `REG_CSGSFS`
                        0x23 and back through `rt_sigreturn`, a forked child running it again, forged
                        `rt_sigreturn` CS killed with SIGSEGV (src/wow64.rs, safe; the blob and its
                        handlers in sys.rs), `wx` (PUI-42): the W^X opt-in, generated code run and
                        rewritten in an rwx page, fork with and without kind 15, MDWE, execve
                        (src/wx.rs, safe; `sys::Jit`), `bigmem [oom]` (PUI-43): 2.5 GiB of private
                        memory, and a forked child exhausting RAM OOM-killed (src/bigmem.rs, safe),
                        `signals`: asynchronous signals (a forked pty session
                        leader's SIGWINCH + ^C handlers, kill to itself, SIGCHLD, EINTR and SA_RESTART on a
                        pipe read, rt_sigsuspend, rt_sigpending + rt_sigtimedwait, tgkill to a thread;
                        src/signals.rs, safe), `landlock`: Landlock ABI 3 + directory scopes in a forked
                        child after PR_SET_NO_NEW_PRIVS (src/landlock.rs, safe), `kmsg`: /dev/kmsg records in order +
                        syslog READ_ALL, `kmsg ro` refused (src/kmsg.rs, safe), `scope`: directory snapshot + rollback of /tmp/scope,
                        child scopes + RESTRICT, /dev/aetherion-bus kernel intents + a PUBLIC intent served
                        to a child (src/scope.rs, safe), `faults`: SIGSEGV/SIGILL/SIGTRAP handlers
                        that read si_code, si_addr and REG_TRAPNO/ERR/CR2 and resume past the
                        faulting instruction, and a fault inside a handler that kills, `abi`: the
                        v4.2.0 calls with Linux's results (madvise/msync/mincore over holes,
                        mmap_min_addr, preadv2/pwritev2, utimensat mtimes, membarrier, close_range,
                        epoll_pwait2, sendmmsg/recvmmsg, MDWE, MemTotal; src/abi.rs, safe), `inet`:
                        AF_INET loopback through std::net (a TCP echo with an `inet-peer` child on an
                        ephemeral port via epoll, non-blocking connect + SO_ERROR, UDP sendmmsg/recvmmsg,
                        `localhost` from /etc/hosts, ENETUNREACH without a provider; src/inet.rs, safe),
                        `mremap`: in place, MREMAP_MAYMOVE carrying the pages, MREMAP_FIXED onto a
                        mapping, refusals, musl's realloc of a growing Vec (src/remap.rs, safe;
                        `sys::AnonMap` owns every range a call may change), `shfutex`: futexes across
                        `fork` in MAP_SHARED|MAP_ANONYMOUS memory and in a memfd mapped at two
                        addresses, woken both ways, private ones never crossing (src/shfutex.rs, safe;
                        `sys::Mapping` waits and wakes), `unlinked` (PUI-48): wineserver's section
                        files: open, unlink, MAP_SHARED (MAP_FIXED at 0x7ffe0000 over nothing, anonymous
                        rw- and PROT_NONE), a new file at the old path apart, the descriptor over
                        SCM_RIGHTS to a forked client mapping the same pages (src/unlinked.rs, safe;
                        `sys::Mapping::fixed` claims its range with MAP_FIXED_NOREPLACE first,
                        `sys::send_fd` / `recv_fd`), `statfs` (PUI-47): the volume's real blocks and
                        free blocks, fstatfs, /proc's magic (src/statfs.rs, safe; `sys::statfs`),
                        `procself` (PUI-49): /proc/self, exe, cwd links to lstat, realpath of
                        /proc/self/exe, a bare-name PATH launch finding itself (src/procself.rs,
                        safe); the `big`
                        feature build is `/bin/ntbig`: a 128 MiB program (src/big.rs, safe) paged in on
                        demand, `fork` + `wait4` wrappers in sys.rs); the one unsafe user program
                        (src/sys.rs only, see rule 1); no dependencies
xtask                   host build runner (std + workspace cherub-fs, cherub-crypto and ophanim-attest without
                        `service`, no crates.io deps); disk.rs builds
                        user/linux-test and user/nt-test (and nt-test `--features big` with its 128 MiB
                        periodic blob, target/user-big) for x86_64-unknown-linux-musl, user/musl-dyn as a
                        dynamic PIE against the host's musl libc.so (target/user-dyn; `musl_libc`: MUSL_LIB or
                        the distribution's path, shipped as /lib/ld-musl-x86_64.so.1), and writes
                        AetherionFS images (the `SOVDATA` volume plain or encrypted: `DataLock`, volume key
                        and salt from /dev/urandom); dynelf.rs = the hand-assembled /bin/pie + its interpreter; usb.rs builds raw GPT + FAT32 ESP images in pure Rust,
                        optionally with the `SOVLOGS` log partition (preallocated record files), and reads
                        its records back (`log_records`) (host-tested, including an independent FAT reader);
                        frame_refs.rs = the seraph-frame reference allowlist + its unsafe-block scanner
                        (check-unsafe); stack.rs = stack-check (`-Z emit-stack-sizes` + `-Z build-std` build in
                        target/stack-check, own ELF parser for .stack_sizes / .symtab / read-only GOT slots,
                        call graph from llvm-objdump, Tarjan SCCs, IST roots) (host-tested); repro.rs =
                        reproducible builds: `--remap-path-prefix` flags for every kernel build,
                        SOURCE_DATE_EPOCH, the kernel image (`__text_start..__rodata_end` from the
                        PT_LOAD bytes) and its PCR 8 (`ophanim_attest::pcr::kernel_pcr`), `repro`
docs/reproducible-builds.md  what makes builds reproducible, `repro`'s MANIFEST, computing PCR 8 as a verifier
docs/design/kaslr-pcr8.md    KASLR vs. a publishable PCR 8 (proposal) + the v4.1 kernel-pointer audit
boot/limine.conf        Limine config (copied into the ISO and the USB image)
scripts/hw-probe-*      read-only ground-truth collectors for bare-metal bring-up (Windows PowerShell: raw ACPI via
                        GetSystemFirmwareTable, PnP + adapter settings; Linux live USB: tables, config space, lspci,
                        dmesg, IOMMU groups, USB/HID), one bundle layout `aetherion-hw-probe/1` (docs/hw-probe.md);
                        bundles go to ~/hw-probe, never into the repository
limine/                 Limine v8.x binary release (git-ignored; `cargo xtask fetch-limine`)
```

## Commands
```
cargo build                    # kernel graph for x86_64-unknown-none (xtask excluded)
cargo xtask build [--release]  # guardrails + kernel ELF + ELF sanity check
cargo xtask iso                # target/aetherion/aetherion.iso (UEFI-only, xorriso)
cargo xtask usb-image [PATH]   # target/aetherion/aetherion-usb.img: raw 64 MiB GPT disk, one FAT32 ESP with
                               # /EFI/BOOT/BOOTX64.EFI (Limine), /boot/limine/limine.conf, /boot/aetherion-kernel;
                               # `dd` it to a stick or Rufus "DD image" mode; boot UEFI, Secure Boot off.
                               # --rootfs: also ship the Linux userland image as /boot/rootfs.img (Limine
                               # module_path; grows the image): with no NVMe volume it is the root, in RAM
                               # (volatile). --rootfs-image IMG: ship an existing AetherionFS image instead.
                               # `iso` and `run` take both options too. --logs (also `run --usb`): add the
                               # 40 MiB `SOVLOGS` partition after the ESP (FAT32, RECORD00..07.LOG, 256 KiB
                               # each, zeroed): Ring 3 writes them in place via /dev/aetherion-logs.
                               # --data (also `run --usb`): add a 32 MiB `SOVDATA` partition after them
                               # (Aetherion data type, a fresh AetherionFS holding /README): mounted as /data.
                               # --passphrase-file F (with --data): encrypt it (format 3, random key and
                               # salt: never reproducible) under F's passphrase; /data stays locked until
                               # /dev/aetherion-data unlocks it. --data-argon2 M_KIB,T: the Argon2id cost
                               # (default 65536,3 = 64 MiB, 3 passes, 1 lane; smaller only for QEMU tests).
cargo xtask run [--headless] [--no-kvm] [--memory 4G] [--no-la57] [--no-x2apic] [--smp 4] [--usb] [-- <qemu args>]
                               # QEMU q35 + OVMF pflash, serial on stdio (--usb: boot the USB image
                               # from a usb-storage stick on qemu-xhci instead of the ISO; --no-x2apic:
                               # -cpu ...,-x2apic, the xAPIC MMIO fallback as on AGESA desktops)
cargo xtask run --selftest ud  # one self-test build interactively (adds isa-debug-exit)
cargo xtask run --headless --linux  # + NVMe (VT-d) with a fresh Linux userland: boots /sbin/init
                               # (namespace 2 = a 16 MiB lane.img served to /dev/nvme-lane, namespace 3 =
                               # a 16 MiB kv.img, the KV cold tier: with a GPU attached, kv + accel start)
cargo xtask disk [PATH]        # build user/linux-test + user/nt-test + user/musl-dyn, write target/aetherion/linux.img
                               # (AetherionFS: /bin/lxtest = /sbin/init = /bin/sh, /bin/nt-test, /bin/ntbig
                               # (128 MiB, a few deduplicated extents), /bin/musl-dyn + /lib/ld-musl-x86_64.so.1
                               # (the host's musl libc.so; /lib/libc.musl-x86_64.so.1 a symbolic link to it),
                               # /etc/rc, /etc/motd, /etc/hosts, /tmp, /var)
cargo xtask test               # host unit tests (descriptors, paging, heap, caps, agents, rings, bus, ACPI,
                               # topology, PCI, IOMMU discovery/policy, NVMe driver, VirtIO-GPU + KMS,
                               # AetherionFS incl. rename + modes, Linux ABI incl. chmod/chown, DRM ioctls + page flip/vblank, dynamic
                               # PIE + interpreter, demand-paged programs + file mappings (small programs prefilled at exec
                               # with no fill job, 2 MiB vs 2 MiB + 1 byte, an 80 MiB program,
                               # fills from Ring-3 faults and kernel copies, fork, ETXTBSY, a changed program ->
                               # SIGBUS, unlink / rename-over keep mapped pages, writable > 64 MiB -> ENOMEM), AF_UNIX + SCM_RIGHTS, AF_INET loopback (TCP/UDP, ephemeral ports, non-blocking connect, refusals) + the /dev/aetherion-inet provider (byte rings, datagram records, refusals, provider loss), /dev/kmsg + syslog (record format, EPIPE, seeks, refusals), symbolic links (walk, ELOOP, nofollow paths, snapshots, the format feature), hard links (link counts, unlink / rename over a name, the format feature, the 65000 limit, subtree restores keeping outside names or refusing CrossLinked, linkat AT_SYMLINK_FOLLOW / AT_EMPTY_PATH, EXDEV across volumes and scopes), waitid (P_PID / P_PGID / P_ALL, the siginfo_t fields, WNOWAIT, WNOHANG, blocking, EINTR / SA_RESTART, refusals), record locks (SQLite's probe, split/merge, EAGAIN, F_SETLKW wake-up, EDEADLK, OFD, close/exit release), asynchronous signals (handlers on return, EINTR vs SA_RESTART, futex waits left, default actions, SIGCHLD, rt_sigsuspend/rt_sigtimedwait, tgkill, ^C + SIGWINCH, checkpoint queues), Landlock + directory scopes (access folding, layer intersection, EXDEV, links out of a scope, fork/execve inheritance, RESTRICT_DIRS, LIST/SCOPE_PATH; cherub-fs scope checks by object), memfd + MAP_SHARED write-back, evdev +
                               # tty + console key sequences (cursor-key mode, Alt), eventfd + timerfd, epoll (ctl wake-ups, EPOLLET edges per object kind,
                               # ONESHOT/EXCLUSIVE, interest per open file description), the v4.2.0 calls (madvise/msync/
                               # mincore over holes, mmap_min_addr, preadv2/pwritev2, MDWE, membarrier,
                               # utimensat mtimes + the FEATURE_MTIME format upgrade, close_range,
                               # epoll_pwait2, sendmmsg/recvmmsg, MemTotal over a hole below 4 GiB),
                               # statfs / fstatfs (each volume's blocks, free blocks and f_fsid, /data
                               # apart from the root, Linux's magic and 0 blocks for /proc /sys /dev pipes),
                               # /proc's magic links (lstat S_IFLNK for self / exe / cwd, readdir agreeing,
                               # stat / open / chdir / a middle component following them, readlink EINVAL
                               # for /proc and every other non-link, ENOENT for what is missing),
                               # mremap (in place, MREMAP_MAYMOVE / FIXED carrying mapped, parked, clean
                               # and unfilled pages, merged areas, refusals, SIGBUS for a page that
                               # cannot be mapped again), shared futexes (processes meeting through a
                               # memfd at two addresses and MAP_SHARED|MAP_ANONYMOUS, private ones never
                               # crossing, CMP_REQUEUE between shared words, a shared CLONE_CHILD_CLEARTID),
                               # open, unlinked files (st_nlink 0, read/write/ftruncate, MAP_SHARED and
                               # MAP_FIXED at 0x7ffe0000 over nothing / anonymous rw / PROT_NONE, a new
                               # file at the old path never aliased, SCM_RIGHTS to another process,
                               # released with the last descriptor and mapping; cherub-fs orphans: rename
                               # over, hard links, a mount sweeping a crash's, rollback / subtree restore),
                               # fault signals (every vector, si_code, nesting,
                               # altstack, the kill paths), /sys inventory + /proc/cpuinfo (CPUID decoding,
                               # flag masking, topology, caches, PCI, NVMe serial gating, the DRM link,
                               # /sys/bus/usb: root hubs, hubs, interfaces, hot plug, Linux formats; the
                               # driver's listing, devnums and generation vs. the simulated xHCI), /dev/aetherion-net lanes, /dev/aetherion-bus +
                               # PR_AETHERION_CAPS + directory snapshots, reboot, ntsync, signals/SUD, lanes, gaming
                               # cores, KV tiers + BLAKE3 restore checks, kv.* intents, accelerator EDF,
                               # SHA3/SHA-256/ML-KEM/ML-DSA incl. OpenSSL interop, PCRs/log/quotes/HID batches,
                               # TPM driver vs. SimTpm, attest.* intents, /dev/aetherion-attest + sealed enclaves,
                               # Wasm verifier/interpreter/fuel/host gating + ext.* intents, checkpoint seal/
                               # serialization/tamper rejection + snap.* intents, freeze/capture/restore/fork,
                               # context images, AetherionFS subtree restore + tree digests, Win32 names/
                               # handles-as-capabilities/NT sync/QPC/W^X VM/files/DXGI lanes/MissingSymbol,
                               # WIN32_IMPORT/CALL from Ring 3 + soft-start blocking/containment/Win32
                               # checkpoints, soft-start engine/shims/bundles/PII stripping/adapt.* intents,
                               # SVM/VMX structures, guest memory/x86 interpreter/exit decoding/passthrough/
                               # hv.* intents, VirtIO-Net driver vs. a simulated device + IOMMU model, RTL8125
                               # driver vs. a mock register file (bring-up, MAC sources, link parsing, ring
                               # wraps, RX errors/runts/IOMMU faults, copy-once TX, a mesh on an RTL8125), UDP
                               # parsing, blackhole policy + Ring-3 block rules, raw-frame classification + raw lanes (ARP/UDP/TCP
                               # between two NICs, beside a PCM1 stream), stream sessions/tamper/replay, mesh + net.* intents,
                               # GPT parsing (CRCs, geometry, overlaps, backup fallback, 4 KiB sectors) + boot
                               # disk by GUID (clones refused), Bulk-Only mass storage vs. simulated disks
                               # (reads, 4 KiB blocks, READ(16), behind a hub, readiness, stalls cleared,
                               # protocol violations give the disk up, replug = new disk), USB write windows
                               # (writes only inside the window, before any command; write-protected sticks,
                               # short writes, missing SYNCHRONIZE CACHE), FAT32 record files + `SOVLOGS`
                               # planning (cross-links, chains, wrong type/name, extents outside),
                               # /dev/aetherion-logs (in place, ENOSPC/EPERM/EROFS, capability decides),
                               # the SOVLOGS + SOVDATA image builder + the self-test's byte-diff check,
                               # SOVDATA planning (type, name, alignment, size, overlaps), /data in the
                               # personality (a second volume: routing, st_dev, EXDEV, links across the mount,
                               # objects never mixed, kind 14 attenuation, Landlock scopes into /data),
                               # ChaCha20/BLAKE2b/Argon2id RFC + OpenSSL vectors, encrypted AetherionFS
                               # (no plaintext on disk, wrong passphrase, lock header / superblock / node /
                               # extent / misplaced-block tampering, downgrade slot refused, dedup + snapshots
                               # + gc + xattrs, per-volume tags), /dev/aetherion-data (locked /data absent,
                               # status, malformed commands, EKEYREJECTED + EAGAIN backoff, forked child
                               # EACCES, unlock, EALREADY, plain volume ENODEV),
                               # xHCI driver vs. a simulated controller + IOMMU model (handoff incl. forced,
                               # enumeration of keyboard/mouse/hub/combo/storage, EP0 size fix-up, stall
                               # recovery, ring wraps, hot plug, rogue DMA, wedged controller, shutdown; USB2
                               # hubs: a QEMU-like full-speed hub, high-speed TTs (Single- and Multi-TT, the
                               # STT fallback), a full-speed hub behind a high-speed one, five tiers and no
                               # sixth, unplug/replug behind a hub releasing keys and memory, a USB3 hub listed
                               # beside its working USB2 half, hostile hub descriptors / hanging resets /
                               # over-current, slots running out behind a hub, shutdown with hubs), HID
                               # boot report decoding, descriptor parsing, mouse reports in both protocols
                               # (3/4-byte boot, report IDs, 12/16-bit axes, a combo interface, boot
                               # fallback), HID report descriptors + Consumer
                               # keys (fixtures written from the HID spec's layouts) + fuzzing, GOP simpledrm blits, FADT reset /
                               # PM1 blocks + DSDT `\_S5_`, the hand-assembled dynamic pair)
cargo xtask selftest [CASE..]  # boot each self-test, check dump + exit code (--list for cases);
                               # smp/smp-4level/smp-topology (-smp 4/8, SMT), xapic (-smp 4 with
                               # -cpu ...,-x2apic: xAPIC MMIO page claimed, xAPIC timer on every CPU, IPIs +
                               # TLB shootdowns 3 runs with zero leaks, no ICR timeouts), iommu (intel-iommu + edu;
                               # VT-d must run on queued invalidation, waits completed in the run),
                               # iommu-amd (amd-iommu,dma-remap=on + edu), irq-remap-amd (amd-iommu
                               # intremap=on + edu with a 64-bit DMA mask: 5 forged MSIs (fixed, lowest
                               # priority, NMI, INIT, ExtINT) DMA'd to 0xfee0x000 aborted, no CPU
                               # interrupted; edu's MSI remapped (0xfee00000, index 0) and delivered on
                               # three CPUs, a forged index aborted, table freed with the last entry;
                               # e1000e MSI-X entry 0 remapped; 3 runs, zero frames leaked),
                               # ring (cross-CPU SPSC/MPSC),
                               # bus (two scoped agents), user/user-4level (Ring 3 round trips on
                               # SYSRETQ, a rewritten RCX/R11/RFLAGS back exactly via IRETQ, SS
                               # reloaded after Ring-3 traps, SGDT #GP under UMIP, the top user page
                               # refused, RIP = user_limit() refused, a fetch from the top page #PF),
                               # nvme/nvme-amd (64 MiB NVMe image under VT-d/AMD-Vi, booted twice:
                               # queues + MSI-X, AetherionFS snapshot/corrupt/rollback/remount, persistence;
                               # boot 2 sees boot 1's xattr as Tampered: no TPM, per-boot volume key),
                               # gpu/gpu-amd (Linux image + virtio-gpu-pci,iommu_platform=on under VT-d/
                               # AMD-Vi: MSI-X controlq, rogue DMA blocked + logged, `lxtest drm` from Ring 3
                               # 3x with zero leaks, QMP screendump of gpu0 checked pixel for pixel),
                               # linux/linux-amd/linux-4level (Linux userland image under VT-d/AMD-Vi:
                               # /sbin/init run twice (its programs' read-only pages prefilled at exec),
                               # refusals, zero-leak accounting, `lxtest cputime`:
                               # a 2 s spin's own ticks vs wall clock and CLOCK_PROCESS_CPUTIME_ID,
                               # /proc/stat sums, per-CPU elapsed, idle other CPUs; the suite's
                               # FUTEX_WAKE_OP (ADD + XOR of a word three threads hammer with their own
                               # atomics: no update lost; a waiter woken only when the comparison holds), eventfd/
                               # timerfd wake-ups, epoll (a cross-thread ADD wakes a blocked waiter, EPOLLET
                               # 1,0,1,0, an idle ET wait sleeps 300 ms on almost no CPU, a closed fd's
                               # number re-added; no epoll watch left) and a thread stack overflow caught by Rust's SIGSEGV
                               # handler on its altstack; `nt-test scope` 3 runs with zero leaks, no Ring-3
                               # snapshot or bus state left; `nt-test faults` 3 runs (10 fault signals
                               # handled each, two children killed by SIGSEGV: a fault inside the handler
                               # and an rt_sigreturn to 2^47 (never entered), the top user page refused
                               # to mmap, the third leaving every count as the second); `nt-test abi`
                               # 3 runs (MemTotal = the memory map's usable RAM, 65 membarrier barriers
                               # acknowledged by every CPU each; the third leaving every count as the
                               # second; no "not implemented" line for 27/280/299/307/324/327/328/436/441
                               # in any Linux self-test log); `nt-test inet` 3 runs (AF_INET loopback:
                               # TCP echo with a child via epoll, non-blocking connect, UDP, localhost,
                               # ENETUNREACH; no socket, port or epoll watch left; the third leaving every
                               # count as the second); `nt-test links` 3 runs (an install run and
                               # renamed through its link, physical `..`, ELOOP, musl's libc.musl alias
                               # running /bin/musl-dyn, hard links: link + linkat (AT_SYMLINK_FOLLOW,
                               # AT_EMPTY_PATH) st_nlink 5, a program run through its second name, EEXIST /
                               # EPERM / EXDEV; the third leaving every count as the second); `nt-test wait`
                               # 3 runs (a spawned command collected by waitid P_PID after a WNOWAIT look,
                               # WNOHANG, a blocking wait, CLD_KILLED, P_PGID 0 + P_ALL over forked
                               # children, EINVAL / EBADF / ECHILD; the third leaving every count as the
                               # second); `nt-test
                               # locks` 3 runs (F_GETLK -> F_UNLCK, a child refused then woken by the parent's
                               # close, OFD locks; no lock or waiter left); `nt-test signals` 3 runs
                               # (pty SIGWINCH + ^C, kill(self), SIGCHLD, EINTR + SA_RESTART, rt_sigsuspend,
                               # rt_sigtimedwait, tgkill to a thread: >= 8 handlers, >= 2 EINTR, >= 1
                               # restart per run, no pty left; the third leaving every count as the
                               # second); `nt-test landlock` 3 runs (PR_SET_NO_NEW_PRIVS's EINVAL
                               # checks, then a forked child sets it, reads it back + NoNewPrivs: 1,
                               # and is restricted to two directories + /bin: EACCES outside, EXDEV across scopes, a restricted
                               # program it runs, a second layer + RESTRICT_DIRS; the third leaving every
                               # count as the second); `nt-test mremap` 3 runs (in place, ENOMEM without
                               # MAYMOVE, a move carrying the pages, FIXED onto a mapping, refusals, musl
                               # realloc of a Vec to 16 MiB: >= 2 mappings moved per run; the third leaving
                               # every count as the second); `nt-test shfutex` 3 runs (a forked child
                               # woken only by the parent's FUTEX_WAKE on MAP_SHARED|MAP_ANONYMOUS memory,
                               # the parent by the child's, a memfd view at another address woken through
                               # the parent's, private waits reached by no wake of the other process: >= 3
                               # shared waits per run, no futex queue or shared memory left; the third
                               # leaving every count as the second); `nt-test unlinked` 3 runs (open ->
                               # unlink -> MAP_SHARED, MAP_FIXED at 0x7ffe0000 over nothing / anonymous
                               # rw / PROT_NONE, a new file at the old path kept apart, SCM_RIGHTS to a
                               # forked client mapping the same pages; 0 orphans on the volume after each
                               # run; the third leaving every count as the second); `/bin/musl-dyn`
                               # 3 runs through the real ld-musl (load addresses, TLS in 9 threads,
                               # catch_unwind, files, a dynamic child, ld-musl as the program mapping it
                               # itself; the third leaving every count as the second); `ntbig big`
                               # 3 runs: a 128 MiB program paged in on demand (marker + samples, write(2)
                               # from unfilled pages, VmRSS far below its size, a forked child refilling,
                               # ETXTBSY, an exec of itself; fewer than 512 fills, at least half on pooled
                               # buffers, none failed, no backing
                               # left, the third run leaving every count as the second); reboot
                               # persistence),
                               # compat/compat-amd (Linux image under VT-d/AMD-Vi, 4 GiB, PUI-41..43:
                               # `nt-test wow64` 3 runs: 32-bit code on 0x23/0x2b with int $0x80 TLS
                               # (FS 0x63) + an LDT GS, 10^9 iterations through preemptions, ud2 /
                               # compat SYSCALL / SYSENTER as signals with REG_CSGSFS 0x23 and back via
                               # rt_sigreturn, a forked child (inherited LDT), forged CS killed; zero
                               # leaks, the third run leaving every count as the second; `nt-test wx`
                               # 3 runs: W+X refused by default and to a child without kind 15, then
                               # PR_AETHERION_WX: generated code in an rwx page returns 42, rewritten
                               # 43, shared rwx refused, a child rw- without the capability / rwx with
                               # it, MDWE refusing, execve back to W^X; zero leaks; the kernel W^X
                               # audit still 0 W+X and 0 USER leaves; `nt-test bigmem` 3 runs: 2.5 GiB of
                               # private memory touched, verified (VmRSS) and freed, zero leaks; then
                               # `nt-test bigmem oom` twice: a forked child exhausting RAM is OOM-killed
                               # (SIGKILL) at the kernel's frame reserve, the parent and kernel go on,
                               # the second kill leaving every count as the first; `nt-test statfs` 3 runs
                               # (PUI-47: / is AETH with non-zero blocks and free blocks, 1 MiB + fsync
                               # takes >= 256 of them, fstatfs agrees, /proc 0x9fa0 with 0 blocks,
                               # ENOENT); `nt-test procself` 3 runs (PUI-49: lstat of /proc/self, exe,
                               # cwd S_IFLNK, stat follows, realpath(/proc/self/exe) = /bin/nt-test, a
                               # bare-name PATH launch resolving itself); 240 s limit),
                               # ramroot/ramroot-amd (no NVMe: the Linux image as Limine module
                               # /boot/rootfs.img, USB image under VT-d / ISO under AMD-Vi, 1G: mounted in
                               # RAM, /sbin/init + `lxtest ramroot` (/tmp write + read back) 3 runs with zero
                               # leaks, `nt-test scope` as in linux (snapshots on the RAM root), a commit, module BLAKE3 unchanged and equal to the image file's;
                               # booted twice: init's counter and /tmp start over, boot medium unchanged),
                               # win/win-amd (Linux image + 16 MiB lane namespace + virtio-gpu under VT-d/
                               # AMD-Vi: `nt-test` ntsync 8-thread stress, SUD SIGSYS round trips + FS/GS
                               # under preemption, NVMe + GPU lanes, read-only lane; 3 runs with zero
                               # leaks, then block-lane revocation -> EACCES from Ring 3),
                               # kv/kv-amd (Linux image + lane ns2 + 16 MiB KV ns3 + virtio-gpu under VT-d/
                               # AMD-Vi, -smp 4 on one L3: agent llm's 6 MiB of KV caches in the VRAM window,
                               # NPU/CPU GEMV, `lxtest game 600` as DRM master -> VRAM -> DDR -> NVMe and gaming
                               # cores, background threads kept off them, lossless BLAKE3-verified restore,
                               # kv.* intents incl. corrupted cold copy -> -74; 3 runs with zero leaks),
                               # attest/attest-amd (Linux image under VT-d/AMD-Vi: boot measurements, attest.*
                               # quotes verified independently, tampered -> -74, wrong nonce -> -116, rogue ->
                               # -13; signed HID batch; `lxtest enclave` seals itself + `lxtest intruder` blocked
                               # and audited; 3 runs with zero leaks),
                               # ext/ext-amd (VT-d/AMD-Vi: a Wasm packet filter on the Ring-0 filter hook,
                               # an infinite loop trapped on fuel -62 in blocking slices while a heartbeat
                               # thread keeps ticking, host capability dropped -> trap + ExtDenied, rogue and
                               # malformed loads refused; 3 runs with zero leaks),
                               # snap/snap-amd (Linux image under VT-d/AMD-Vi: `lxtest snap` frozen and
                               # checkpointed with an AetherionFS scope, mutated, a flipped page bit -> -74,
                               # restored (RAM, threads, fd offset, files rewound; the process verifies itself),
                               # forked from the checkpoint; 3 runs with zero frame/page-table/heap/cap leaks),
                               # adapt/adapt-amd (Linux image under VT-d/AMD-Vi: `nt-test adapt` calls QPC, NT
                               # events, W^X NtAllocate/NtProtect, NtCreateFile from Ring 3, then a missing
                               # XInput symbol: checkpoint + CoW snapshot, a faulting Wasm shim rewound (RAM +
                               # AetherionFS), a correct one promoted, a signed bundle exported with zero
                               # identifiers, rogue refused; 3 runs with zero leaks),
                               # hv/hv-amd (VT-d/AMD-Vi + edu: the same guest (`ID` via VMMCALL) on AMD-V VMRUN with
                               # nested paging and on the emulated vCPU, its VMCALL (#UD) variant on the emulated
                               # vCPU (nested KVM rewrites VMCALL: see Conventions), five rogue guests -> -14 + HvFault,
                               # edu passed through behind its own domain with host-frame DMA blocked and
                               # attributed (HvDmaBlocked), a spinning guest -> -11, refusals; 3 runs, zero leaks),
                               # mesh/mesh-amd (VT-d/AMD-Vi + two virtio-net-pci,iommu_platform=on NICs on one
                               # hub: PSK + ML-KEM session, 64 zero-copy video frames + 16 inputs, telemetry
                               # blackholed before DMA (built-ins, a net.policy rule inbound, a Wasm hook),
                               # NetBlocked audits, mismatched keys refused, refusals; 3 runs with zero frame/
                               # page-table/heap/cap/thread/ring/IOVA/budget leaks),
                               # netraw/netraw-amd (Linux image under VT-d/AMD-Vi + one
                               # virtio-net-pci,iommu_platform=on,disable-legacy=on on QEMU's user network with a
                               # guestfwd `cat` echo at 10.0.2.100:7: `nt-test net` leases 10.0.2.15 by DHCP,
                               # SET_IPV4, ARPs the gateway, resolves `localhost` through slirp's DNS, opens,
                               # echoes and closes a TCP connection, all on a raw lane from Ring 3; a SYN to
                               # :4317 blackholed (-EPERM before DMA), a POLICY_ADD rule blocks DNS and is
                               # removed, built-in rule 1 cannot be; a second raw lane -EBUSY; `nt-test net ro`
                               # refused with EACCES; `nt-test provider` registers on /dev/aetherion-inet (a
                               # second registration EBUSY, its own sockets loopback only) and carries an
                               # `inet-remote` child's TcpStream::connect_timeout echo to 10.0.2.100:7 and a UDP
                               # DNS query over the raw lane, a reader child (child scope Net READ) EACCES; no
                               # registration, ring or socket left; `nt-test kmsg` reads /dev/kmsg in order
                               # (xHCI, NVMe and NIC attach lines) + syslog READ_ALL, `kmsg ro` refused; a bare qemu-xhci: `lxtest sysinfo` checks /proc/cpuinfo's
                               # model name against the kernel's CPUID brand string, every cpuN topology/cache
                               # node, the PCI ids (virtio-net + xHCI among them), eth0's MAC, nvme0n1's size and
                               # that writes are refused, `lxtest sysinfo ro` is refused the NVMe serial; 4 runs: NIC back at 10.77.0.1, 5 rules, no lane, and runs
                               # 3 and 4 each leave every frame/page-table/heap/agent/cap/thread/stream/IOVA
                               # count as the run before),
                               # xhci/xhci-amd (VT-d/AMD-Vi + qemu-xhci with usb-kbd + usb-mouse: attest's HID
                               # source is USB, keyboard + mouse enumerated (Configured, endpoints running),
                               # the domain maps exactly the driver's pages, 300 No Ops wrap both rings,
                               # xtask injects `hi!` + Enter and mouse motion/click over QMP on each ready line:
                               # Linux key codes, text, dx/dy, monotonic TSC stamps, the same events from the
                               # attest source, interrupts taken; Ctrl+C / Ctrl+D on a second ready line
                               # type 0x03 / 0x04; Meta + Shift + an F13..F24 key on a third (QEMU's usb-kbd
                               # cannot send F23: its `f13` arrives as usage 0x6c = F17; the Copilot chord
                               # Meta + Shift + F23 is host-tested); rogue GET_DESCRIPTOR DMA to a kernel page and
                               # an unmapped IOVA blocked + logged; 3 attach/detach runs with zero leaks),
                               # hub/hub-amd (Linux image under VT-d/AMD-Vi + qemu-xhci with a usb-hub on root
                               # port 1 and usb-kbd + usb-mouse on its ports 1 and 2: the hub Configured with its
                               # status-change endpoint running and the Hub + port count given, the devices at
                               # root.1 / root.2 (route strings, root port, full speed, no TT, in the controller's
                               # slot contexts), the domain = the driver's pages; xtask `device_del`s the keyboard
                               # and `device_add`s it on the same hub port over QMP: slot and pages released, the
                               # mouse untouched, then re-enumerated with the same pages; `lxtest hub` reads the
                               # injected keys and motion through evdev and the same keys as a terminal line, then
                               # Ctrl+C / Ctrl+D; `lxtest usb` reads /sys/bus/usb/devices with the keyboard out
                               # (1-1.1 gone, hub 1-1 and mouse 1-1.2 kept) and after the replug (QEMU's ids,
                               # classes, 12 Mb/s, 03/01/01 + 03/01/02, product strings; xHCI port 5 = 1-1);
                               # rogue GET_DESCRIPTOR DMA through the keyboard behind the hub
                               # blocked + logged; 3 attach/detach runs, the third leaving every count as the
                               # second; QEMU's usb-hub is full speed only, so the TT paths are host-tested),
                               # desktop/desktop-amd (Linux image under VT-d/AMD-Vi, no VirtIO-GPU: /dev/dri/card0
                               # is the GOP simpledrm fallback; qemu-xhci keyboard + mouse fed over QMP:
                               # `lxtest desktop` = /bin/pie through /lib/ld-aetherion-x86_64.so.1, AF_UNIX
                               # socketpair + SCM_RIGHTS (sealed memfd, pipe, a socket; a socket into its own queue
                               # -> ETOOMANYREFS) to a child, named stream +
                               # datagram sockets, rename/renameat2, GOP page flip + vblank events read via
                               # epoll, evdev keys/motion + the same keys as a tty line, TIOCGWINSZ = the console
                               # grid, Ctrl+C ends a foreground child with SIGINT (^C echoed) and Ctrl+D gives
                               # EOF, Up/Delete/F1/Home/Alt+x typed as Linux's console sequences in a canonical
                               # line and raw in cursor-key mode (ESC [ ? 1 h); a GOP scanout held 300 ms while kernel writers on 2 other CPUs keep the
                               # console draining a backlog: the framebuffer stays the client's picture pixel
                               # for pixel, and turning the scanout off repaints the console; `nt-test grab`:
                               # with event0 grabbed, the injected text, Ctrl+C and Ctrl+D arrive as evdev
                               # events only (the terminal reads nothing, ^C ends no one); `lxtest desktop`
                               # pty: `lxtest setsid sh` on /dev/pts/0 answers `echo hi` typed into the
                               # master (echo + output, \r\n), ^D ends it, the master then reads EIO,
                               # ^C on /dev/pts/1 ends a sleeping session leader and its child (one
                               # foreground group) with SIGINT, /dev/pts
                               # empty again; `nt-test shared` =
                               # MAP_SHARED file + memfd coherence and write-back; `lxtest usb`: keyboard 1-1 and
                               # mouse 1-2 at 480 Mb/s with QEMU's ids under root hubs usb1/usb2; 3 runs, zero leaks),
                               # reboot (lxtest reboot: EPERM without the power capability, then a real
                               # restart: volume committed, reset register; QEMU -no-reboot exits 0),
                               # usb (the USB image booted by OVMF from a qemu-xhci usb-storage stick under
                               # AMD-Vi: wall clock from the CMOS RTC, which must show the host's UTC date and
                               # agree with a re-read within 2 s, HPET rate vs. the TSC within 5%, xHCI
                               # enumerated, a second bootable stick (the same files plus one, so another GPT
                               # disk GUID) on the port before the boot stick: the boot disk is found by
                               # Limine's GPT disk + partition GUIDs, not by position, its ESP boot sector and
                               # last block read; both sticks carry `SOVLOGS` (--logs), the root is the Linux
                               # image in RAM and a 16 MiB foreign NVMe drive (a pattern) is attached: the
                               # write window is checked against the GPT and the log volume's own boot
                               # sector, 12 writes to the MBR/GPT/ESP/FATs/root directory are refused before
                               # any command, `lxtest logs` writes boot N's record from Ring 3 (`ro`: EACCES);
                               # both sticks also carry an *encrypted* `SOVDATA` (--data --passphrase-file,
                               # Argon2id 8 MiB t = 2): the boot stick's is locked at boot, its window = the
                               # partition (GPT-checked), 8 writes beside it and to the GPT/ESP/SOVLOGS
                               # refused; `lxtest unlock` sees no /data, a forked child EACCES on
                               # /dev/aetherion-data, a wrong passphrase EKEYREJECTED then EAGAIN, unlocks
                               # after the wait (then EALREADY); a flipped ciphertext bit of /README's extent
                               # on the stick reads Corrupt, restored it reads; `lxtest data` counts boot N in
                               # /data/boots (st_dev 0x802, EXDEV both ways, links out of /data; `ro`: EACCES);
                               # booted twice (unlocked again): boot 2 finds boot 1's record and count;
                               # afterwards every changed byte of the boot stick lies in RECORD00.LOG, which
                               # the host's FAT reader reads as boot 2, or in SOVDATA, which the host unlocks
                               # (a wrong passphrase refused) and mounts (/boots = 2, no plaintext README), and
                               # the decoy stick + NVMe drive are byte-identical; hardware inventory lines checked)
cargo xtask run --headless -- -device intel-iommu -device edu   # boot with an emulated IOMMU
cargo xtask run --headless -- -device intel-iommu -drive file=disk.img,if=none,id=nvm,format=raw \
    -device nvme,serial=aetherion0,drive=nvm   # NVMe (mounts an AetherionFS volume, e.g. a selftest image)
cargo xtask check-unsafe       # framekernel guardrails only (+ the frame reference allowlist)
cargo xtask repro [--keep]     # reproducible release build: copies the tracked files (working tree) to two
                               # trees at different paths under $TMPDIR/aetherion-repro (never inside a cargo
                               # project: cargo merges parent .cargo/config.toml files, which changes the
                               # build), runs `xtask iso --release` + `usb-image --release` in each (same AETHERION_COMMIT / SOURCE_DATE_EPOCH / LIMINE_DIR), requires a
                               # byte-identical kernel, ISO and USB image and writes
                               # target/aetherion/repro/MANIFEST (SHA-256s, Limine inputs, kernel image
                               # digest, PCR 8); see docs/reproducible-builds.md
cargo xtask stack-check [--release]  # kernel rebuilt with -Z emit-stack-sizes (target/stack-check):
                               # fails on a frame > 16 KiB or a #DF/NMI/#MC static path > the IST
                               # stack; prints the worst IST paths and what is unbounded (indirect
                               # calls, recursion). Needs the llvm-tools component (llvm-objdump).
cargo clippy --workspace --exclude xtask && cargo fmt --all
```
Before declaring kernel work done: `cargo xtask check-unsafe`, `cargo xtask stack-check`, `cargo fmt --all --check`,
clippy clean (workspace, all `aetherion-kernel/selftest-*` features together, xtask, and the host
crates with `--tests`), `cargo xtask test`, `cargo xtask selftest` all PASS, and `cargo xtask run
--headless` boots to `Aetherion Framekernel: Boot complete` without panic.
**Boot messages are version- and phase-neutral:** the kernel prints `BANNER` (`Aetherion
Framekernel: Ring 0 Online`) at entry and `BOOT_COMPLETE` (`Aetherion Framekernel: Boot complete.
Halting BSP.`) at the end; xtask matches both through its own `BANNER` / `BOOT_COMPLETE`
constants (every finishing self-test expects `BOOT_COMPLETE`). The release is printed on its own
line under the banner and on the inventory screen: `aetherion   v<version> (<commit>)`, the
version from `workspace.package.version` (`env!("CARGO_PKG_VERSION")`), the commit from xtask
(`AETHERION_COMMIT`: `git rev-parse --short=12`, `-dirty` with uncommitted changes; `unknown` for a
plain `cargo build`); every self-test checks that line against xtask's own version. A release
changes only the workspace version. Never put a version or phase number in a boot message or a
self-test expectation; change the kernel and xtask constants together.
Every self-test boot that logs its `attest` line (`kernel image N KiB -> PCR 8 xxxxxxxx..`) is checked
against the PCR 8 xtask computes from the kernel ELF it booted (`repro::kernel_measurement`).
**Reproducible builds:** every kernel build xtask runs adds `--remap-path-prefix` for the checkout
(`.`), `CARGO_HOME` (`/cargo`) and `RUSTUP_HOME` (`/rustup`) through `cargo --config` (added to the
target's rustflags, never replacing them); the ISO's staged files and xorriso get
`SOURCE_DATE_EPOCH` (env, else the commit time of HEAD, else 2026-01-01); the USB image is
deterministic by construction; `AETHERION_COMMIT` in the environment overrides git. Never add a
build time, host name or absolute path to the kernel or an image. **The console prints no kernel
virtual address** outside trap/panic dumps (no HHDM offset, GDT/IDT base, heap or window address):
under KASLR it would give the slide away (docs/design/kaslr-pcr8.md); physical device and RAM
addresses are fine.
Self-test logs: `target/aetherion/selftest/<case>.log` (second boots: `<case>-reboot.log`; disk images
`<case>.img`). QEMU exit codes: 33 finished,
35 trap dumped, 37 panic, 0 = VM reset (triple fault).

## Conventions
- Kernel output: `kprint!`/`kprintln!` → crash ring → serial + framebuffer. Never
  block or spin waiting on another CPU in logging or panic paths.
- QEMU quirks: amd-iommu translates emulated devices only with `dma-remap=on` and after
  a per-device INVALIDATE_DEVTAB_ENTRY; its IO_PAGE_FAULT events carry devfn (not BDF)
  and put the access direction in non-spec bits. VT-d serves cached translations without
  logging permission faults. Same-vector IPIs coalesce while pending (one IRR bit).
  amd-iommu remaps interrupts only with `intremap=on`, which under KVM needs `-machine
  kernel-irqchip=split` (xtask adds it whenever an `intremap=on` IOMMU is on the command line; every
  AMD self-test uses it, so the drivers run on remapped MSI / MSI-X as on the target board). Its
  remapping is per DTE (no control-register enable), unchecked against IntTabLen, logs nothing for
  a blocked interrupt, and attributes a DMA write into the MSI window to the I/O APIC's requester
  ID (00:14.0), not the device's. `edu` clamps DMA addresses to its `dma_mask` (28 bits by default).
  amd-iommu also reports every IO_PAGE_FAULT address as 0 (its event encoder masks bits
  64..127 away): attribute AMD faults by source and time, not address. QEMU's virtio-gpu,
  like its NVMe, answers OK when the IOMMU blocked a backing (the failed translation is
  bounce-buffered).
  With a NIC attached, OVMF tries a PXE boot before the CD unless the CD is boot entry 0 (under KVM
  its DHCP wait runs in real time): xtask attaches the ISO as `ide-cd,...,bootindex=0`.
  Under WSL2 KVM, QEMU 10.2 itself can wedge before the kernel starts with the mesh cases' two
  hub-connected virtio-net NICs (about 1 boot in 3: main thread in `io_uring_enter`, vCPUs parked,
  SIGTERM ignored; the log ends at `BdsDxe: starting Boot0002` or is empty, the case times out).
  Nothing of Aetherion has run; verify `mesh mesh-amd` with `--no-kvm` when that happens.
  QEMU's NVMe completes a command *successfully* when the IOMMU dropped its DMA (bounce
  buffer, write-back error ignored): prove confinement by checking memory + the fault log.
  **Nested KVM rewrites `VMCALL`:** when Aetherion runs under KVM (WSL2: Hyper-V -> KVM -> Aetherion),
  an Aetherion guest's `VMCALL` never reaches Aetherion as the `#UD` that AMD silicon raises. KVM
  intercepts `#UD` itself, keeps exceptions it intercepts (`nested_svm_exit_special`) and
  patches the instruction into `VMMCALL` in guest memory (`KVM_X86_QUIRK_FIX_HYPERCALL_INSN`);
  on the guest's r-x code page that write arrives as a nested page fault (write, final
  translation) at the `VMCALL`'s own address, and the VM is stopped (`-EFAULT`). Bare metal and
  TCG deliver the `#UD`. So the hv self-test runs its hardware-backend guest with `VMMCALL`
  (`samples::hello_with(IdCall::Vmmcall)`) and covers `VMCALL` via `#UD` on the emulated backend
  and in host tests. Never relax the nested page protections to let the patch through.
- **Real hardware (USB boot):** Limine is unsigned, so Secure Boot must be off. Check a board against
  `scripts/hw-probe-*` bundles (docs/hw-probe.md) before guessing: raw IVRS/MADT/MCFG/FADT, the NIC's
  revision, link and Windows power settings (Fast Startup + shutdown Wake-on-LAN leave an RTL8125
  advertising 10 Mbit/s only; the bring-up renegotiates). An AMD fTPM whose
  `TPM2` start method needs ACPI methods is reported as unusable on the inventory screen (software
  PCR bank, per-boot keys), not fatal. Real-board firmware gets the same treatment: IVMD regions
  are logged, never applied, and unknown ACPI/IVRS structures are counted and logged, never a
  panic. Nothing on a non-Aetherion NVMe drive is ever written (see `storage::init`). Without
  serial, the last screen (inventory + `BOOT_COMPLETE`) is the diagnostic, so keep it to one
  screen. AGESA may hide x2APIC from CPUID: the xAPIC fallback then brings every thread online
  (`timer xAPIC timer ...`, `smp ... (xAPIC MMIO, one shared UC page)`). Every xHCI is reset and
  owned by Aetherion after boot (the firmware's USB keyboard support ends at the handoff); a USB
  keyboard on a root port or behind USB 2.0 hubs (a desktop's internal hub, a monitor's, a dock's)
  drives the live key test after `BOOT_COMPLETE`. A USB3 hub's SuperSpeed half is listed only;
  keyboards and mice are USB2 devices on its USB2 half, which is enumerated.
- AetherionFS volume key (xattr MACs) is `storage::volume_key(uuid)` = keyed derivation of
  (`attest::machine_key()`, uuid): sealed in TPM NV when a TPM is present, **per boot** otherwise
  (QEMU has no TPM here: attributes MAC'd in an earlier boot read as `Tampered` and must be
  re-attested). Never reintroduce a key constant in the image.
- Hardware-independent logic goes in crates that are testable on the host
  (`#![cfg_attr(not(test), no_std)]`); add host tests to `cargo xtask test`.
- **Linux personality** (`virtue-linux` + `kernel/linux.rs`): `LINUX` (IRQ-safe spinlock)
  guards the personality's *bookkeeping* only (processes, threads, fds, pipes, futexes,
  address-space slots) and is never held across slow work. Slow work is a **job**
  (`jobs.rs`: volume I/O, program loading, fork copies, GPU/DRM commands): the handler asks
  for its k-th job; if the per-thread log has the result it is served, else the request is
  recorded and the call returns `Dispatch::Job`; the kernel drops `LINUX`, runs the job
  (taking `STORAGE` / `GPU` as needed), hands it back with `job_done` and re-dispatches the
  call, which replays to the same point. Rule: **a handler changes no personality state before
  its last job** (stale or unused results are released through `discard`). Fork checks the
  parent's address space out of its slot; siblings that need it block (`Step::Block` / fault
  `Step::Wait`) until it is back. Slow teardown (committing closed files, freeing address
  spaces, closing DRM clients) is `Deferred` and runs right after `LINUX` drops.
  Blocking calls return `Step::Block` and record a `Pending` (what they wait for) instead of
  sleeping under the lock. Wake-ups and new threads come back as `Effects` and are applied
  before the lock is dropped (so a new thread is attached before it can run). Signal
  handlers (`signals.rs`; `rt_sigaction` per process, mask and `sigaltstack` per thread) run for
  asynchronous signals (next bullet) and two synchronous sources: a SUD `SIGSYS` (a blocked, ignored or default SIGSYS kills, as do an
  unreadable selector (SIGSEGV) and a refused `rt_sigreturn` frame (SIGSEGV)), and the
  **synchronous fault signals**: a Ring-3 exception that demand paging does not serve becomes
  Linux's signal (`signals::classify`: #DE -> FPE_INTDIV, #DB -> TRAP_BRKPT, #BP -> SIGTRAP
  `SI_KERNEL`, #UD -> ILL_ILLOPN, #NP/#SS -> SIGBUS `SI_KERNEL`, #PF -> SEGV_MAPERR / ACCERR at
  CR2, #MF / #XM -> the FPE code of the unmasked x87 / SSE flag, #AC -> BUS_ADRALN, #GP and the
  rest -> SIGSEGV `SI_KERNEL`, as Linux reports them) delivered on the faulting thread's handler
  (SA_ONSTACK, SA_NODEFER, SA_RESETHAND honoured) with `REG_TRAPNO`/`ERR`/`CR2` filled in.
  A fault signal that is blocked, ignored, default, without `SA_RESTORER`, or whose frame does
  not fit (SIGSEGV: "no room") kills, as on Linux; so does a fault inside its own handler (the
  signal is masked there). During a soft-start trial the handler runs first; only a fault that
  would kill is contained. There is no job control: stop signals kill (by default; SIGTSTP/TTIN/
  TTOU can be handled or ignored, SIGSTOP cannot), no `^Z`.
  `execve` clears the SUD configuration and resets handled signals. W^X is absolute except for
  the opt-in below: no W+X segment (ELF loading is always strict), and no W+X mmap or mprotect
  (DRM dumb buffers, memfds and shared file mappings are `MAP_SHARED` rw-/r--, never executable;
  device mappings cannot be mprotect'ed or mremap'ed). **W^X opt-in (PUI-42, `linux-abi/wx.rs`,
  ABI in `docs/abi/aetherion-compat.md` section 2):** `prctl(PR_AETHERION_WX = 0x5043_0002,
  ENABLE 1 | GET 2, 0, 0, 0)`; ENABLE needs EXECUTE on the process's `Object::WxCompat`
  (capability kind 15, `caps::kind::WX_COMPAT`; `init` holds the original, the personality
  EXECUTE|GRANT, kernel-started writers EXECUTE; **not** in a process's default child scope
  (`Scope::initial`), so a child gets it only after `SET_CHILD_SCOPE(15, EXECUTE)`, and
  `SET_CHILD_SCOPE(0, ..)` leaves kind 15 alone), and is refused under MDWE `REFUSE_EXEC_GAIN`
  (`EPERM` both). Then `mmap`/`mprotect` accept W+X for **private** memory only (anonymous or a
  private file copy); shared, device and Win32-native (`NtAllocateVirtualMemory`) memory stay
  refused. The flag lives in the `Mm` (all threads, vfork), is kept by `fork` only when the child
  receives the capability (else its W+X areas and pages are rw-), dies with `execve`; MDWE refuses
  W+X mmap/mprotect even then. An opted-in process is not checkpointable (`EOPNOTSUPP`). Counted in
  `Stats::wx_enabled`, logged per process.
  Each syscall dispatch sets `Linux::now` (deadlines, the vblank clock) and ends with `shm_sweep`.
  `rename`/`renameat`/`renameat2` (NOREPLACE, EXCHANGE) are one AetherionFS job (WRITE on the
  volume; across `/proc`, `/sys`, `/dev` -> `EXDEV`; a directory into itself -> `EINVAL`); open
  descriptions and working directories under the moved path follow it. `CLOCK_REALTIME` is `platform::realtime_ns()` (CMOS RTC at boot + TSC; 2026-01-01 fallback).
  Memory accounting in tests: run `AetherionFs::gc` + `drop_caches` before comparing heap counts
  (and `Heap::trim(0)` before comparing page tables across a cold first run: freed small runs
  and slab pages stay mapped until a trim, so their page tables depend on where transient
  buffers fell).
- **Asynchronous signals** (`linux-abi/asig.rs`, issue #31): `kill`, `tkill`/`tgkill`, the
  terminals' `^C` / `^\` and `SIGWINCH` (a `TIOCSWINSZ` that changes the size, to the foreground
  group) and a child's `SIGCHLD` (`CLD_EXITED` / `CLD_KILLED`, pid, status) reach handlers.
  `Linux::post_signal` decides (never under any other lock than `LINUX`, never ending anything
  itself): signal 0 checks only; SIGKILL/SIGSTOP end the process; an ignored signal (`SIG_IGN`, or
  the default of SIGCHLD/CONT/URG/WINCH) is dropped unless a thread blocks it or waits for it; a
  default-fatal one kills at once when a thread does not block it, else stays pending; a handled
  one is queued (process queue, or the thread's for `tkill`/`tgkill`: one instance per signal,
  real-time ones too) and **one thread that can take it is interrupted** (`Effects::interrupt` ->
  `sched::interrupt`: woken if blocked, its CPU sent the wake IPI if it runs there, so the Ring-3
  run ends as a preemption). Delivery is **on return to Ring 3** (`Linux::signal_on_return`, after
  every system call and every preemption; not while a fork has the address space out): the lowest
  deliverable signal, the thread's queue first, one handler per return through `signal::deliver`.
  A call that would block (also on its re-dispatch after a wake-up) while a signal is deliverable
  is **interrupted** (`Linux::interrupt_block`): it leaves its futex / NT-sync / `F_SETLKW` queue
  and fails `EINTR`, or under `SA_RESTART` is rewound (`signal::restart_syscall`) to run again after
  the handler; `pause`, `rt_sigsuspend`, `rt_sigtimedwait`, `poll`/`ppoll`, `epoll_wait`/`pwait`/
  `pwait2`, `nanosleep`/`clock_nanosleep` and a timed futex wait never restart; a vfork parent's
  wait, a Win32 call and a soft-start symbol wait are never interrupted. `rt_sigsuspend` swaps the
  mask until a handler runs (its frame restores the old mask; a freeze gives it back first),
  `rt_sigpending` reports pending & blocked, `rt_sigtimedwait` takes a signal of its set or blocks
  until one comes or its timeout (`EAGAIN`). Pending sets are in checkpoints (since personality
  `STATE_VERSION` 4). Counters: `signals_queued`, `signals_delivered`, `interrupted`, `restarted`.
- **32-bit segment calls and `int $0x80`** (`linux-abi/i386.rs`, PUI-41; the complete Ring-3 contract
  is `docs/abi/aetherion-compat.md`, self-contained: keep it in step with every change): an `int $0x80`
  call is dispatched by its i386 number through `i386::native` (exit 1, read 3, write 4, getpid 20,
  modify_ldt 123, sched_yield 158, gettid 224, set_thread_area 243, get_thread_area 244, exit_group 252);
  any other i386 number is `ENOSYS` (logged once as an i386 call): there is no i386 personality, 32-bit
  code calls the 64-bit side as pure WoW64 does. A restarted call (`SA_RESTART`) gets its i386 number
  back (`i386::restart_nr`). Syscall User Dispatch sees the raw number, as Linux's. `set_thread_area`
  (205; entry -1 picks the first free slot and writes it back first, `ESRCH` when none; Linux's
  `tls_desc_okay`; slots 12..=14 else `EINVAL`), `get_thread_area` (211) and `modify_ldt` (154:
  functions 0 read (at most 512 entries), 1 / 0x11 write (exactly 16 bytes), 2 `read_default_ldt`
  (128 zero bytes); results as an unsigned int, as Linux's) work on the frame's TLS slots
  (`UserContext`, per thread, copied by `clone`/`fork`) and LDT (per address space, through
  `UserSpace::set_ldt` / `ldt` / `copy_ldt`; copied by `fork`, gone with `execve`'s new space).
  **Deviations, all refusals:** code and 16-bit descriptors `EINVAL`; compat-mode `SYSCALL` and
  `SYSENTER` are signals (SIGILL / SIGSEGV), never calls; a thread with segment state or a process
  with an LDT is not checkpointable (`EOPNOTSUPP`: `Parked::segments`, the context image has no
  selectors).
- **`waitid`** (system call 247, PUI-40; `syscalls.rs` `waitid`, sharing `wait4`'s selection and
  reaping): `P_ALL`, `P_PID` (id > 0), `P_PGID` (id 0 = the caller's group; < 0 `EINVAL`); `WEXITED`
  reports exited and killed children as `SIGCHLD` with `CLD_EXITED` (`si_status` = the exit code's low
  byte) or `CLD_KILLED` (the signal), `si_pid`, `si_uid` 0, writing exactly Linux's six fields after
  checking the whole 128-byte `siginfo_t` is writable (`EFAULT`: the child stays a zombie); returns 0.
  `WNOWAIT` leaves the zombie (its time stays with it), `WNOHANG` with nobody answers 0 and zeroes the
  six fields, otherwise the call blocks like `wait4` (any child's exit wakes it; `EINTR`, or restarted
  under `SA_RESTART`). No job control: `WSTOPPED` / `WCONTINUED` are accepted and never match;
  `__WALL` / `__WCLONE` / `__WNOTHREAD` accepted (every child is a process). Unknown options, none of
  `WEXITED|WSTOPPED|WCONTINUED`, an unknown id type `EINVAL`; no pidfds (`pidfd_open` is `ENOSYS`), so
  `P_PIDFD` is `EBADF`; no matching child `ECHILD`. `rusage` (5th argument) as `wait4`'s.
- **Dynamic programs** (`linux-abi/elf.rs`, `jobs.rs` `load`): static, static-pie, PIE and
  `ET_EXEC` programs with or without `PT_INTERP`. A PIE loads at `DYN_BASE` (0x5555_5555_0000), its
  interpreter at `INTERP_BASE` (0x7f00_0000_0000), each with strict W^X and no overlap; an
  interpreter must be `ET_DYN` without its own `PT_INTERP`, and the whole load (both images,
  measured into PCR 9) is one job. The auxv carries AT_PHDR/PHENT/PHNUM of the *program*, AT_BASE
  (the interpreter's base, 0 without one), AT_ENTRY (the program's entry; execution starts at the
  interpreter's), AT_PAGESZ and AT_RANDOM. Relocation is the interpreter's job: the kernel never
  writes into a loaded image. The image ships `/bin/pie` + `/lib/ld-aetherion-x86_64.so.1`
  (hand-assembled in `xtask/src/dynelf.rs`; the same pair runs on a host Linux kernel) and a **real
  musl dynamic program**: `/bin/musl-dyn` (`user/musl-dyn`, safe std Rust linked against the host's
  musl `libc.so`, `DT_NEEDED libc.so`) with that `libc.so` as `/lib/ld-musl-x86_64.so.1`. The
  linux self-test runs it three times: loaded at `DYN_BASE` / `INTERP_BASE`, TLS in nine threads, a
  `catch_unwind` (LLVM libunwind through ld-musl's `dl_iterate_phdr`), files, a dynamic child, and
  **ld-musl run as the program** (`/lib/ld-musl-x86_64.so.1 /bin/musl-dyn child`: the kernel maps
  only the loader, which `mmap`s the program's segments itself, as it loads every shared library).
  ld-musl's startup `membarrier(REGISTER_PRIVATE_EXPEDITED)` registers (see the memory-calls bullet).
  The personality's user half ends at `elf::USER_TOP` = 2^47 - 4096 (Linux's `TASK_SIZE_MAX`, the
  frame's reserved top page; the stack top `mm::STACK_TOP` is the same): a fixed `mmap` or an
  `mprotect` reaching it -> `ENOMEM`, a hint there lands below, `ARCH_SET_FS/GS` at or above it ->
  `EPERM`, and a context the frame refuses to enter (a handler's `rt_sigreturn` to 2^47) ends the
  process with SIGSEGV (`Linux::unenterable`).
- **Demand-paged programs and file mappings** (`linux-abi/fill.rs`, `mm.rs`, `jobs.rs` `load`):
  - `execve` streams the program once (1 MiB reads, at most `MAX_PROGRAM` = 1 GiB; an image may
    span `MAX_DYN_SPAN` = 4 GiB): SHA-256 for PCR 9 (before it runs), a BLAKE3 digest per 64 KiB
    chunk (`CHUNK` = AetherionFS's extent size), and the bytes of writable segments, which are
    populated at once. Read-only segments become *pieces* of an `Arc<Backing>` (the personality's
    own READ handle, the object, the size and, for programs, the chunk digests: the image is
    **pinned**) and are filled on demand. A program (or interpreter) of at most `PREFILL_MAX` =
    2 MiB keeps its stream buffers (never one larger than 1 MiB) and installs those pages at exec
    instead (`Mm::prefill`: the bytes just measured, clean pages with their area's permissions, no
    fill job, each page copied through one reused 4 KiB buffer: a freed heap run of 16+ pages is
    unmapped at once with a TLB shootdown on every CPU, so no 64 KiB temporaries on this path), so
    a small program is read once; best effort: a page it cannot install (no memory,
    `MAX_CLEAN`) is left to demand paging, never marked failed. `fork` children still fill the
    clean pages they touch.
  - Fills are jobs (the volume needs `STORAGE`, never under `LINUX`): a Ring-3 fault returns
    `Dispatch::Job` and the kernel takes the fault again after `job_done`; a kernel copy
    (`copy_in`) answers the internal `EFILL`, the memory records what it wants, and the dispatcher
    runs the fill and replays the call whatever the handler made of the error (no job-log entry:
    fills never change a call's job sequence). One fill covers up to 64 KiB of the faulting
    address's window forward. A fill job carries a reused buffer set (`mm::FillBufs`: the
    composed pages + one chunk, 64 KiB each, a heap run whose release would be a TLB shootdown on
    every CPU) out of `Linux::fill_pool` (at most `FILL_POOL` = 4 sets, taken and returned under
    `LINUX`, no other lock) and back in `job_done`; with no process left the pool goes to
    `Deferred` (freed with `LINUX` dropped), so between-run counts never depend on how many fills
    overlapped. `linux::wait` reaps through `with_linux` so that happens before it returns. A pinned chunk whose digest no longer matches (the file changed)
    fails: `SIGBUS` (`BUS_ADRERR`) on a fault, `EFAULT` on a copy. File mmaps have no digests
    (Linux semantics: a read-only private mapping sees the live file until a page is filled).
  - Writable file-backed pages are always populated (eager `.data`, eager writable private
    mmaps, `mprotect` adding WRITE fills its range first), so `copy_out` never needs a fill.
    A writable private file mapping reads at most 64 MiB of the file (`MAX_FILE_MAP`; needing
    more -> `ENOMEM`, probed with one byte).
  - Accounting: filled read-only pages are *clean* (`MAX_CLEAN`, 64 GiB), the rest *private*
    (`MAX_PAGES`, 64 GiB, PUI-43; was 2 GiB each); `PROT_NONE` drops a clean page (filled again
    later), adding WRITE makes it private, `fork` copies private pages only (the child fills its
    own clean pages). The limits bound the bookkeeping (one map entry per page in the `Mm` and in
    the frame's regions: about 1% of the memory tracked), RAM is the real limit: **the kernel's
    frame reserve** (`cherub_mm::user_reserve_frames`: 1/32 of usable RAM, 8..256 MiB) is never
    given to user pages (`KSpace::alloc_page` -> `ENOMEM`, counted in `linux::user_reserve_stats`),
    so Ring 3 cannot starve the heap, page tables or drivers. A Ring-3 page fault that finds no
    page (the reserve, or `MAX_PAGES`) first sleeps and retries (`Step::Wait`, 10 ms, for up to
    `OOM_GRACE_NS` = 2 s: a dying process's memory is released and scrubbed after `LINUX` drops),
    then is Linux's **OOM kill**: SIGKILL, logged `out of memory`, no handler
    (`Stats::oom_kills`, `oom_waits`). A kernel copy that finds none answers `ENOMEM`.
  - A pinned program's file cannot be opened for writing or `O_TRUNC` nor truncated while it
    runs (`ETXTBSY`). Unlink and rename over a mapped file first fill every page of it in every
    address space (`before_removal`: a stat job, then fills; `EMMWAIT` blocks while a fork has
    a space out), then, after the removal job (the call's last), every space lets go of it
    (`after_removal`: pieces dropped, clean pages private). A directory rollback (snapshot or
    checkpoint restore) that replaces a running program's file is not materialized: its next
    fill fails the digest check (`SIGBUS`). Checkpoints read every unfilled page in at capture
    (self-contained images, no format change).
  - The last holder of a backing closes its handle in `Deferred::run`;
    `Linux::backing_residue()` must be 0 once every process is gone (the self-tests check the
    kernel snapshot's `backings`). Stats: `file_fills`, `fill_errors`, `prefilled_pages`,
    `fill_buffers_reused`.
- **Memory calls, MDWE, `membarrier`** (`syscalls.rs`, `mm.rs`, `shm.rs`), as Linux answers them:
  - `madvise` (Linux's advice set; `MADV_WIPEONFORK`/`KEEPONFORK` -> `EINVAL`, never pretended: a
    forked child would share its parent's RNG state), `msync` (a plain `MS_ASYNC` at once, others
    after the write-back) and `mincore` answer `ENOMEM` when the range has an unmapped page (Bun probes
    the null page this way). `MADV_DONTNEED` drops anonymous (heap, stack) and clean file pages;
    `mincore` reports populated, parked and device pages resident.
  - `mmap_min_addr` = `elf::USER_BOTTOM` (65536, `/proc/sys/vm/mmap_min_addr`): `MAP_FIXED` /
    `MAP_FIXED_NOREPLACE` below it -> `EPERM`, a hint there lands above.
  - `PR_SET_MDWE` / `PR_GET_MDWE` (Linux 6.6): `REFUSE_EXEC_GAIN` makes `mprotect` adding
    `PROT_EXEC` to a mapping without it `EACCES` (new `PROT_EXEC` mappings stay allowed);
    `NO_INHERIT` (only with `REFUSE_EXEC_GAIN`) clears the flags at fork and execve; set flags never
    change (`EPERM`). On top of W^X; with the PUI-42 opt-in, MDWE also refuses every W+X `mmap` /
    `mprotect` (Linux's `map_deny_write_exec`) and the opt-in itself.
  - `membarrier`: `QUERY` (no RSEQ commands), per-process registrations (`Proc::membarrier`, kept
    by fork, cleared by execve), `GET_REGISTRATIONS`; a private expedited barrier without its
    registration -> `EPERM`. A barrier is a `HostJob::Membarrier` (`smp::barrier_all`, `LINUX`
    dropped), skipped for a private barrier of a one-thread process.
  - `mremap` (`Mm::mremap`, v4.2.1): `MREMAP_MAYMOVE` and `MREMAP_FIXED` (which needs `MAYMOVE`) on
    private mappings, as Linux answers them: the old range must lie in one area (adjacent areas of
    the same permissions and contents count as one, as Linux merges them; `EFAULT`), `old_len` 0,
    `MREMAP_DONTUNMAP`, unknown flags, overlapping `FIXED` ranges, an unaligned or out-of-range target
    `EINVAL`, a target below `mmap_min_addr` `EPERM`; device / `MAP_SHARED` mappings stay `EINVAL`.
    Growing extends the area in place when the space after it is free, else moves it with `MAYMOVE`
    (`ENOMEM` without: musl copies); shrinking unmaps the tail. Everything is checked before anything
    changes. A move carries the pages themselves (mapped, parked, clean, failed), the file pieces
    and the permissions: nothing is copied or zeroed, and a page the space cannot map again (no
    memory for page tables) faults `SIGBUS`, never reads zero. A grown file mapping's last piece
    grows with it. `Stats::mremap_moves` counts moves.
  - `preadv`/`pwritev`/`preadv2`/`pwritev2` (flags 0 and `RWF_NOAPPEND`, others `EOPNOTSUPP`, which
    musl falls back on; offset -1 = the file position). A positioned write always writes at its
    offset, `O_APPEND` or not (Linux appends without `RWF_NOAPPEND`).
  - `close_range` (`CLOEXEC`; `UNSHARE` is `EINVAL` while other threads share the table),
    `epoll_pwait2` (a `timespec`, NULL = forever), `sendmmsg`/`recvmmsg` (loops over
    `sendmsg`/`recvmsg`: only the first message may block, a block or error later returns the count,
    so a re-dispatched call never sends twice; `recvmmsg`'s timeout is validated only).
  - `utimensat`/`futimens`: AetherionFS keeps one wall-clock time per object, the mtime (`stat`
    reports it as atime, mtime and ctime): writes, truncates and directory changes stamp it from the
    volume clock (`AetherionFs::set_clock`: `platform::realtime_ns` at mount), `UTIME_NOW` /
    `UTIME_OMIT`, a null path names the descriptor; WRITE on the volume (as `chmod`), `/proc` and
    `/sys` `EPERM`, devices without effect, before 1970 `EINVAL`. A volume is upgraded to format
    version 2 (`FEATURE_MTIME`) by its first stamped inode: v4.1 kernels then refuse to mount it.
    Images xtask writes have no clock, but their musl alias link makes them version 2
    (`FEATURE_SYMLINK`, next bullet).
- **Record locks** (`linux-abi/locks.rs`, issue #38): `fcntl` `F_GETLK`/`F_SETLK`/`F_SETLKW` (owner:
  the process) and `F_OFD_GETLK`/`F_OFD_SETLK`/`F_OFD_SETLKW` (owner: the open file description), as
  Linux keeps them, advisory only. A file is its AetherionFS object, its memfd, or else its
  description. One owner's ranges never conflict with each other (a new lock splits and replaces its
  overlapping ranges and merges adjacent ones of the same type); a POSIX and an OFD lock of one
  process are different owners. `F_GETLK` writes back the first conflicting lock (`SEEK_SET`,
  `l_len` 0 = to the end, `l_pid` = the owner's pid or -1 for OFD) or **`F_UNLCK` and nothing else**
  (SQLite's WAL index probes the DMS byte this way and spins for ~10 s on any other answer).
  `F_SETLK` -> `EAGAIN` on a conflict, `F_SETLKW` blocks (re-checked whenever a lock is released or
  weakened; `EDEADLK` when the holder waits, through POSIX owners, for the caller). Read locks need a
  readable descriptor, write locks a writable one (`EBADF`); OFD calls need `l_pid` 0. A process's
  locks on a file go with any close of a descriptor of it and at exit; an OFD's with its last close;
  forks inherit no POSIX lock. Not carried by checkpoints. `Linux::lock_residue()` must be `(0, 0)`
  once every process is gone (the kernel snapshot's `locks`).
- **Symbolic links** (issue #30; `cherub-fs` `symlink` / `readlink` / `walk`, `files.rs` `path_at`):
  an AetherionFS inode kind (3) whose target (<= 4095 bytes, stored verbatim, never resolved at
  creation: it may dangle) lives in inline `LINK` records; the first link sets `FEATURE_SYMLINK`
  (format version 2, refused by kernels that predate it). Every path syscall resolves a volume path
  with `Linux::path_at`: one `FsJob::Walk` (READ) walks it a component at a time as Linux does
  (`..` physically, so `a/link/..` is the parent of the target; absolute targets from the root;
  `ELOOP` after 40 links; a trailing `/` follows), stops at the mount points `/proc`, `/sys`, `/dev`
  (the rest is resolved lexically there), and returns the canonical path the operation then uses
  (cwd and directory descriptors keep canonical paths). A path that never touches the volume (no
  `..`, under a mount point) takes no job. The last component is followed except by `lstat`,
  `AT_SYMLINK_NOFOLLOW`, `O_NOFOLLOW` (`ELOOP` on a link), `O_CREAT|O_EXCL` (`EEXIST`), `readlink`,
  `symlink`, `mkdir` (`EEXIST`), `unlink` / `rmdir` (`ENOTDIR`) and `rename` (the link itself moves);
  `O_CREAT` through a dangling link creates its target; `fchmodat(AT_SYMLINK_NOFOLLOW)` on a link
  `EOPNOTSUPP`. `execve` and `PT_INTERP` follow links inside the load job. `symlink(at)` needs WRITE on
  the volume (committed at once; `/proc` / `/sys` `EPERM`, `/dev` names `EEXIST`); `readlink(at)` of a
  non-link `EINVAL`. `lstat` reports `S_IFLNK | 0777` with the target's length, `getdents` `DT_LNK`.
  Snapshots, subtree restores and `tree_digest` carry links as links.
  **`/proc`'s magic links (PUI-49, `procfs::lookup` / `follow`):** `/proc/self`, `/proc/<pid>/exe`,
  `cwd` and `fd/N` are `S_IFLNK` to `lstat` and `getdents` (`DT_LNK`); `path_at` follows `self`, `exe`
  and `cwd` as Linux does (a trailing one unless nofollow, a middle one always; `ELOOP` past 40), so
  `stat`, `open`, `chdir` and `realpath` reach the program or directory (`fd/N` is only read by
  `readlink`). `readlink` of any other existing `/proc` path is `EINVAL`, of a missing one `ENOENT`
  (musl's `realpath` reads every component). Hard links: next bullet.
- **Hard links** (PUI-compat; `cherub-fs` `link`, `files.rs` `link_path`): a file or symbolic link may
  have several names, one object (contents, attributes, mode, mtime shared). AetherionFS counts them in
  a `kind::NLINK` record (`u32` 2..=`MAX_LINKS` = 65000; absent = 1; never on a directory); the first
  one sets `FEATURE_HARDLINK` (format version 2, refused by kernels that predate it). `unlink` and a
  `rename` over a name drop one name; the object goes with its last. `rename` between two names of
  one object does nothing (POSIX). `restore_subtree` (directory snapshots, checkpoint scopes,
  soft-start rewinds) keeps names outside the directory and recomputes every count, and refuses
  (`CrossLinked`, `EXDEV`) rather than change a file an outside name shows: files outside the scope
  are never touched. `link` (86) / `linkat` (265): `AT_SYMLINK_FOLLOW` (else the link itself, as
  Linux's `link`), `AT_EMPTY_PATH` (an open volume file by its description's path, which must still
  name its object: else `ENOENT`; a directory `EPERM`, anything else `EXDEV`), other flags `EINVAL`,
  an empty name `ENOENT`. One job (WRITE on the process's capability for both names, committed at
  once): across the root and `/data` or two directory scopes `EXDEV`, outside every scope `EACCES`,
  `/proc` `/sys` `/dev` `EXDEV`, a directory `EPERM`, an existing name `EEXIST`, a bound socket name
  `EPERM`, `EMLINK` past the limit. `stat` / `fstat` report `st_nlink` (directories 1, as btrfs).
  Removing a name of a mapped file whose object keeps another name fills nothing (`before_removal`).
  A process restricted to a scope links only within it; a name an unrestricted process links into
  a scope reaches the file through that scope (as on Linux, Landlock is path-based).
  - `MemTotal` / `sysinfo` `totalram` = the memory map's usable RAM
    (`MemoryStats::ram_total`), not the frame bitmap's span (holes included).
- **File modes and ownership** (`files.rs` `chmod_path` / `chmod_fd`, AetherionFS `set_mode`): permission
  bits (`0o7777`) are stored per inode; a file `open(O_CREAT)` creates and a directory `mkdir` creates
  get `mode & ~umask`; never-set inodes report the defaults (files and directories `0o755`).
  `chmod`/`fchmod`/`fchmodat`/`fchmodat2` need WRITE on the process's volume capability (`fchmod`
  also through a read-only descriptor) and commit at once; `/proc` and `/sys` -> `EPERM`; device
  nodes, socket names, pipes, sockets, ptys and memfds accept without effect. Modes are **reported,
  never enforced**: Aetherion is single-user (uid/gid 0) and capabilities decide access. The `chown`
  family succeeds only for owner/group 0 or -1 (no change), otherwise `EPERM`. `statx`,
  `sendfile` and `copy_file_range` are quiet `ENOSYS` (std falls back to `stat` and read/write),
  so `std::fs::copy` works (the suite's `file-modes` test, on NVMe and the RAM root).
- **`statfs` / `fstatfs`** (`files.rs` `statfs_of`, PUI-47): resolved as `stat` / `fstat` are (so
  `ENOENT` / `EBADF` / `EFAULT` as theirs) and classified by `st_dev`: the root (0x801) and `/data`
  (0x802) are one `FsJob::Statfs` each (`Volume::statfs`, READ or any scope; the personality's own
  capability for that volume): `f_type` `AETH`, `f_bsize` = `f_frsize` = 4096, `f_blocks` the
  volume's blocks, `f_bfree` = `f_bavail` the blocks not in use (garbage counts as used until the next
  collection), `f_fsid` from the volume UUID, `f_namelen` 255, `f_files` / `f_ffree` 0 (as btrfs).
  `/proc`, `/sys`, `/dev`, memfds, pipes, sockets and anonymous inodes answer Linux's magic
  (`0x9fa0`, sysfs, tmpfs, pipefs, sockfs, anon_inodefs) with 0 blocks. `virtue-compat` places Wine
  prefixes on `/data` only when it reports free space (every filesystem read 0 before).
- **AF_UNIX** (`linux-abi/unix.rs`): `SOCK_STREAM` and `SOCK_DGRAM`; socket/socketpair/bind/
  listen/accept4/connect/send*/recv*/shutdown/get+setsockopt, epoll readiness. Bookkeeping only:
  messages are byte vectors under `LINUX`, never shared memory. Limits: 256 KiB per stream
  direction, 256 queued datagrams of at most 208 KiB, backlog 128, 253 descriptors per
  `SCM_RIGHTS`. Names live in the personality, not on AetherionFS (`Kind::Sock` on stat): binding a
  path needs WRITE on the volume and an existing parent; a path outlives its socket as a stale
  name (connect -> `ECONNREFUSED`, bind -> `EADDRINUSE`) until unlinked, as on Linux; abstract
  names go with the socket. Opening a socket name -> `ENXIO`; unlink/rename move the name.
  `SCM_RIGHTS` passes open file descriptions (refcounts), `AF_UNIX` sockets (connected ones and
  listeners) included, under the **cycle-free rule**: a socket in flight never holds a socket in
  flight. A message carrying sockets is refused with `ETOOMANYREFS` when one of them already holds
  a socket (its receive queue, or that of a connection waiting in its backlog) or when the holder
  (the receiving socket, or the listener its unaccepted connection waits on) is in flight or one
  of those carried, so no GC is needed and closing a holder releases its queue in one step
  (`Sockets::inflight` counts queued references per socket); a stream never merges bytes across a later
  segment that carries descriptors. `Linux::socket_residue()` must be `(0, 0)` once every
  process is gone and every name unlinked (bound `AF_INET` ports count with the names).
- **AF_INET loopback** (`linux-abi/inet.rs`, the issue #29a ABI): `127.0.0.0/8` TCP and UDP served
  wholly by the personality on `unix.rs`'s queues (`Sock::family`; a socket's name is its
  `sockaddr_in`), no Ring-3 process involved. Bind `0.0.0.0` or `127/8` (else `EADDRNOTAVAIL`);
  port 0 and an unbound connect/send/listen take an ephemeral port (32768..=60999, source
  `127.0.0.1`); a destination `0.0.0.0` is `127.0.0.1`; anything outside `127/8` goes to the
  network provider (next bullet), `ENETUNREACH` without one.
  One socket per (protocol, port) (`Sockets::ports`): a second bind is `EADDRINUSE` whatever the
  addresses (no per-address or `SO_REUSEPORT` sharing), and a port is free the moment its socket
  closes (no `TIME_WAIT`; `SO_REUSEADDR` kept and reported). TCP `connect` to a listener completes
  at once (full backlog: blocks, `EAGAIN` non-blocking), to anything else `ECONNREFUSED`; a
  non-blocking one always answers `EINPROGRESS` (as Linux on loopback), the outcome in `SO_ERROR`
  (`POLLERR` until read) and in a second `connect` (once; `ECONNABORTED` if `SO_ERROR` took it),
  then `EISCONN`. UDP (<= 65507 bytes) never blocks a sender: no receiver, a full queue (256 or
  208 KiB) or a receiver connected elsewhere drops it; a socket connected to an unbound port gets
  `ECONNREFUSED` on its next call; `AF_UNSPEC` dissolves. `SCM_RIGHTS` on `AF_INET` -> `EINVAL`;
  `socketpair` -> `EOPNOTSUPP`; `SOCK_RAW` -> `ESOCKTNOSUPPORT`, ping sockets `EACCES`; `AF_INET6`
  stays `EAFNOSUPPORT` (musl's probe takes it as "no IPv6"). `SO_REUSEADDR/REUSEPORT/KEEPALIVE/
  BROADCAST` and `TCP_NODELAY` are kept, buffer/timeout/`TCP_KEEP*`/`IP_TOS`-style options accepted
  without effect. Images ship `/etc/hosts` (`127.0.0.1 localhost`). Not checkpointable (as AF_UNIX).
- **`/dev/kmsg` and `syslog`** (`linux-abi/kmsg.rs`, issue #24): the kernel's record log is
  `console::KMSG` (`seraph_console::kmsg::RecordLog`, 128 KiB, at most 4096 records), fed by the
  console drain-token holder (its only writer; a second writer drops its byte, nobody waits): one
  record per line, colour escapes and `\r` left out, stamped with `platform::now_ns` when the
  line's first byte is drained, level 6 (0 once the kernel panicked). Readers are lock-free
  (`Host::klog_bounds` / `klog_read`, callable under `LINUX`). `/dev/kmsg` (1:11): Linux's
  `PRI,SEQ,USEC,-;TEXT` records one per `read` from the oldest kept, `EINVAL` for a short buffer,
  `EPIPE` once when records were dropped under the reader, `EAGAIN` / a blocking wait (re-checked
  every 100 ms, `kmsg::POLL_NS`; poll and epoll the same way), `lseek(0, SEEK_SET | SEEK_DATA |
  SEEK_END)`, writes `EPERM`. `syslog`: `READ_ALL` (newest records that fit, oldest first, as
  `<6>[S.UUUUUU] TEXT`), `SIZE_BUFFER`, `SIZE_UNREAD`, `OPEN` / `CLOSE`; the rest `EPERM`. Both need
  READ on the process's `Object::KernelLog` (capability kind 13, writers only): `EACCES` / `EPERM`.
  Not checkpointable.
- **`/dev/aetherion-inet`** (`linux-abi/inetp.rs`, misc 10:244, issue #29b; the complete Ring-3 ABI
  is `docs/abi/aetherion-inet.md`, self-contained: keep it in step with every change): `AF_INET`
  beyond loopback is carried by **one** registered Ring-3 network provider (a user-space TCP/IP
  stack on a raw lane). Registering = opening the device with EXECUTE on the process's
  `Object::InetProvider` (capability kind 12; writers only; a second registration `EBUSY`); the
  last close unregisters (connected streams `ECONNRESET`, connecting ones `ENETUNREACH`, every
  region dropped). Leaving loopback needs a provider (`ENETUNREACH`, checked first) and WRITE on
  the caller's `Object::Net` (`EACCES`); the provider's own sockets never reach it (`ENETUNREACH`). Each
  carried socket gets one 33-page `SharedMemory` region (header page with four free-running
  indices, 64 KiB transmit + 64 KiB receive ring; streams = bytes, datagrams = 8-byte-header
  records) mapped rw-, never executable, at `n << 20` of the provider's descriptor; the kernel
  copies a caller's bytes in and out under `LINUX`, keeps its own indices and range-checks the
  provider's (out of range: `EIO`). 32-byte events (`CONNECT`, `OPEN`, coalesced `TX`/`RX_ROOM`,
  `SHUTDOWN`, `CLOSE`) are read; 32-byte commands (`CONNECTED`/refused, `WAKE`, `EOF`, `RESET`,
  `RELEASE`) are written, all validated before any applies. Blocking, `O_NONBLOCK`, `EINPROGRESS`/
  `EALREADY`/`SO_ERROR`, poll and epoll stay the kernel's (`Sock::prov`). No listening beyond
  loopback; at most 128 regions (`ENOBUFS`). `Linux::inet_residue()` must be `(false, 0, 0)` once
  every process is gone (the netraw self-test checks it per run).
- **eventfd / timerfd** (`linux-abi/eventfd.rs`): open file descriptions like any other (shared by
  `dup`/`fork`, `CLOEXEC`, `O_NONBLOCK` by `fcntl`, `anon_inode:[eventfd]` / `[timerfd]` in
  `/proc/<pid>/fd`), refused by checkpoints (`EOPNOTSUPP`). An eventfd is a counter (Linux's
  semantics: `EFD_SEMAPHORE`, the `u64::MAX - 1` limit, blocked readers and writers wake each
  other). A timerfd (`CLOCK_REALTIME`, `MONOTONIC`, `BOOTTIME`; one-shot or periodic, relative or
  `TFD_TIMER_ABSTIME`; `CANCEL_ON_SET` -> `EINVAL`) runs nothing when it expires: expirations are
  counted on demand from `Linux::now`, and a blocked read, `poll` or `epoll_wait` sleeps until the
  next expiry as its deadline (tick-granular wake-ups, exact counts). A realtime absolute time is
  converted to a monotonic deadline when the timer is set.
- **epoll** (`linux-abi/epoll.rs`, `waitq.rs`): every readiness source (pipes, AF_UNIX, eventfd,
  timerfd, the console and pty terminals, evdev readers, mesh lanes, bus descriptions, DRM events)
  keeps its blocked threads in a `Waitq`, and each wake-up names its edge (`Edge::Read`: data, a
  connection, a hang-up; `Edge::Write`: room; `Both`), counted per direction (timerfd and DRM
  edges are counted from the clock: expirations / due events). Interest is keyed by (descriptor,
  open file description) as Linux keys it by (fd, `struct file`): a `dup` or a fork's copy keeps
  an entry reporting after its number is closed, the entry goes with the description's **last**
  close (`Linux::epolls`, the reverse index `put_file` follows), and a reused number adds again
  without `EEXIST`. A blocked `epoll_wait` waits on every enabled entry's object *and* on the
  instance, so `EPOLL_CTL_ADD` / `MOD` from another thread wakes it (an object that is ready
  already makes no wake-up of its own). `EPOLLET` reports an entry again only when the edge counter
  of a ready direction it watches moved since it last reported (`ADD`/`MOD` re-arm); `ERR | HUP`
  are always watched; `ONESHOT` keeps only the flag bits after firing until `MOD`; `EXCLUSIVE` is
  accepted on `ADD` with Linux's checks (every waiter is still woken) and `EINVAL` on `MOD` (also
  of an exclusive entry); `EPOLLWAKEUP` is dropped. A timed source's deadline is its next *future*
  expiry (`timed_deadline`), so an ET entry that reported a due event sleeps. A nested epoll is
  never reported (readiness 0). `Linux::epoll_residue()` must be 0 once every process is gone (the
  kernel snapshot's `epolls`, checked by the linux, ramroot and desktop self-tests).
- **`/sys` and `/proc/cpuinfo`** (`linux-abi/sysfs.rs`): a read-only, Linux-compatible view of
  the kernel's `Inventory` (a snapshot handed over at boot, formatted under `LINUX` without any
  kernel mutex; only a NIC's live link state is a job).
  `/proc/cpuinfo` has the real vendor, family/model/stepping, brand string, `cpu MHz` (TSC),
  topology (`physical id`, `siblings`, `core id`, `cpu cores`), `cache size` (L2 on AMD, the last
  level elsewhere, as Linux) and CPUID `flags` in Linux's names, **minus what Ring 3 cannot use**:
  user state is FXSAVE-only (CR4.OSXSAVE never set), so xsave/osxsave, the AVX family (avx, avx2,
  avx512*, f16c, fma, fma4, xop, vaes, vpclmulqdq, avx_vnni), fsgsbase and pku/ospke are never
  reported. `/sys`: `devices/system/cpu/cpuN/{topology,cache/indexM}`, `bus/pci/devices/DDDD:BB:DD.F`
  (vendor, device, class, revision, subsystem ids), `class/nvme/nvme0/{model,serial,firmware_rev}`
  and `block/nvme0nM/size` (512-byte sectors; the controller holding the volume only), `class/drm`
  (`card0/dev`, `card0/device` -> the PCI node, the one link, absent for the GOP; `card0-Virtual-N/
  {modes,status}`), `class/net/ethN/{address,mtu,operstate,speed}` (link state read live: one
  `NIC_INFO` job through the personality's mesh capability), `class/input/eventN/{dev,device/name}`,
  and `bus/usb/devices` (issue #25; **live**, not from the boot inventory: `Host::usb` copies the
  kernel's `usb::SYSFS` snapshot, which `usb-keeper` rebuilds under `USB` whenever a driver's
  `generation` moved, so hot plug adds and removes entries): one USB2 + one USB3 root hub per xHCI
  (`usbB`, bus numbers in controller order, a root hub without ports skipped; 1d6b:0002/0003,
  devnum 1, devpath 0, interface `B-0:1.0`), every described device at `B-P[.P...]` (Linux's
  root-hub port numbering: `Info::linux_port`; hub ports dot-separated) with `idVendor`,
  `idProduct`, `bcdDevice`, `bDevice{Class,SubClass,Protocol}`, `bMaxPacketSize0`,
  `bNumConfigurations`, `bConfigurationValue`, `bNumInterfaces`, `bmAttributes`, `bMaxPower`,
  `speed`, `busnum`, `devnum`, `devpath`, `version`, `maxchild` and `manufacturer` / `product` only
  when the device has those strings, in Linux's formats; interfaces `B-P...:C.I` (also inside the
  device's directory) with `bInterface{Number,Class,SubClass,Protocol}`, `bAlternateSetting`,
  `bNumEndpoints`. Never a `serial` (not even read from the device). Entries are directories,
  not links into a `devices/pci*` tree.
  Files are 0444 with size 4096 (a sysfs attribute), directories 0555; a write open is `EACCES`.
  The NVMe **serial** identifies the machine: only a process that may write the volume reads it
  (others `EACCES`; it is still listed). It is not complete Linux sysfs: no `uevent`, no
  `devices/pci*` tree, NICs are `eth0..` in mesh order.
- **Shared memory** (`linux-abi/shm.rs`): `memfd_create` (seals: SEAL/SHRINK/GROW/WRITE) and
  writable `MAP_SHARED` file mappings. A file mapped shared gets a page cache (1-page chunks,
  64 MiB max) with the personality's own read-write handle, **reopened from the descriptor's file
  capability by object** (`FsJob::Reopen`, `Volume::reopen`), never by path (PUI-48): a file that
  is open and unlinked (wineserver's sections) maps, and a file created at its old path since is
  never the one mapped (private file mappings take their `Backing` handle the same way). An
  unlinked file stays on the volume while any file capability names it (an AetherionFS *orphan*,
  `st_nlink` 0) and goes with the last `close`; `Linux` closes every handle through
  `Volume::close`. `read`/`write`/`ftruncate`/
  `fstat` of a cached file go through the cache, so mappings, descriptors and other processes see
  one copy. Kernel copies into device mappings use atomics (`shm::mem_read`/`mem_write`).
  Write-back (`Deferred` `Writeback`: truncate, write, sync jobs) happens on `fsync`/`msync` and
  when the last descriptor and mapping are gone (`shm_sweep`, armed by `shm_note` from file
  close, munmap and address-space teardown). Writable `MAP_SHARED` on an `O_RDONLY` descriptor
  -> `EACCES`. `truncate(path)` of a cached file bypasses the cache (not coherent).
  `MAP_SHARED | MAP_ANONYMOUS` (v4.2.1) is an object of its own with no descriptor (`shm_anon`, at most
  64 MiB, never executable, `MAP_FIXED` / `MAP_FIXED_NOREPLACE` honoured): `fork` children map the
  same pages, and it dies with its last mapping. Like every shared mapping it keeps the permissions it
  was mapped with (`mprotect` to others `EINVAL`, `mremap` `EINVAL`); a `PROT_NONE` one stays a
  private reservation. `Linux::shm_residue()` must be `(0, 0)` once every process is gone.
- **Shared futexes** (`linux-abi/futex.rs`, v4.2.1): a futex without `FUTEX_PRIVATE_FLAG` whose word
  lies in shared memory (a memfd, a file cache, anonymous shared memory, a DRM buffer: `Mm::shared_word`)
  is queued by `(futex::SHARED | memory id, offset in it)`, as Linux keys it by the page, so every
  process mapping that memory, at any address, meets on one queue (memory ids are the frame's
  never-reused `SharedMemory` counter; address-space ids never carry the `SHARED` bit). Private futexes
  and words in private memory keep `(address space, address)`. `WAIT`/`WAKE`(`_BITSET`), both words of
  `REQUEUE`/`CMP_REQUEUE` and `WAKE_OP`, and the `CLONE_CHILD_CLEARTID` wake (shared, as Linux's) key
  this way. `Stats::shared_futex_waits` counts shared waits; `Linux::futex_residue()` (the kernel
  snapshot's `futexes`) must be 0 once every process is gone.
- **Input** (`linux-abi/input.rs`): `/dev/input/event0` (keyboard) and `event1` (mouse), char
  13:64/65, gated by `Object::Input` READ at open: 24-byte `input_event` reads (per-description
  queues of 1024), epoll, `EVIOCGVERSION/ID/NAME/PHYS/UNIQ/PROP/BIT/KEY/LED/GRAB/SCLOCKID` (event0's keys: 1..=248 and
  KEY_ASSISTANT 583). While a
  description grabs the keyboard (`EVIOCGRAB` on event0; `Linux::keyboard_grabbed`) typed text never
  reaches the terminal (no line, no echo, no ^C/^D) and the kernel's after-init key echo is off; the
  grab starts by discarding a half-typed line and ends on `EVIOCGRAB 0` or when its description
  closes (its process dying included). The
  console terminal (`/dev/console`, stdin of console processes): until a keyboard is attached
  (`Linux::attach_tty`) stdin reads EOF; then a line discipline (canonical with ICRNL/ECHO/ERASE/
  KILL/EOF, or raw), non-blocking reads, TCGETS/TCSETS*/TCFLSH/TIOCGWINSZ/TIOCSWINSZ/TIOCGPGRP/
  TIOCSPGRP/FIONREAD; readers wake only on a complete line in canonical mode. ^C / ^\ (ISIG) send
  SIGINT / SIGQUIT to every process of the foreground group (those that ignore it stay; handlers
  run), echoed as `^C` / `^\`. Echo follows
  ECHOCTL (default on): control characters other than Tab/newline echo as `^X`, DEL as `^?`, so a
  typed ESC never reaches the console raw; the kernel's after-boot key echo does the same. TIOCGWINSZ reports
  the framebuffer console's grid (`console::grid()`, handed over by `linux::init` through
  `Linux::set_console_size`; 80x25 on a serial-only boot) until TIOCSWINSZ sets another (a new
  size sends SIGWINCH to the foreground group); the desktop self-test checks it against the `console CxR cells` boot line.
  **Keys without a character** (`linux-abi/keymap.rs`, issue #34): the kernel hands the terminal
  `TtyKey`s (`linux::input` -> `Linux::tty_keys`): a character with its Alt flag (`hid::Input::alt`:
  `ESC` first, Linux's meta-sends-escape) or a Linux key code; Up/Down/Right/Left type `ESC [ A`..`D`
  (`ESC O A`..`D` in cursor-key mode), Home/Insert/Delete/End/PgUp/PgDn `ESC [ 1..6 ~`, F1-F5
  `ESC [ [ A`..`E`, F6-F12 `ESC [ 17..24 ~` (no 22), as Linux's console keymap. Cursor-key mode
  (DECCKM) follows the console's output (`keymap::OutScan`: `ESC [ ? 1 h` / `l`, among other private
  modes, across writes; `ESC c` resets it). The bytes go through the line discipline (canonical: in
  the line, `ESC` echoed `^[`). Ptys are not involved (their master types its own sequences).
- **Terminals and sessions** (`linux-abi/tty.rs`, `pty.rs`): the line discipline above is
  `tty::Tty`, one per terminal (the console's in `InputState`, one per pty pair). Each process has
  a session (`Proc::sid`; the kernel starts session leaders, children inherit), a process group
  (`Proc::pgid`: the kernel's processes lead one, children inherit) and a controlling
  terminal (`Proc::ctty`: `Console` for kernel-started processes, `None` after `setsid`, `Pty(n)`);
  `/dev/tty` (5:0) opens it (`ENXIO` with none). Linux's rules: `setsid` makes the caller leader of
  a new session and group, `EPERM` if a group with its pid exists (it leads one); `setpgid(who,
  pgid)` moves the caller or a child (`ESRCH` otherwise) of its session (`EPERM`) that has not
  exec'd since the fork (`EACCES`, `Proc::execed`), never a session leader (`EPERM`), into a new
  group or a live one of the same session (`EPERM`); `TIOCSPGRP` takes only a live group of the
  caller's session (`EPERM`). `kill(pid)`, `kill(0)` (the caller's group), `kill(-pgid)` /
  `killpg` and `kill(-1)` (everyone but pid 1 and the caller) signal every live member (`ESRCH`
  when there is none; the caller last); `wait4(0)` / `wait4(-pgid)` and `waitid(P_PGID)` wait by
  group. Checkpoints
  carry no group: a restored or forked-from-checkpoint process leads its own session and group.
  A session leader with no ctty gets one by
  opening a pty slave without `O_NOCTTY` or by `TIOCSCTTY` (a terminal another session owns:
  `EPERM`); it becomes that terminal's foreground group. `/proc/<pid>/stat` reports pgrp, session,
  tty_nr and tpgid. **Ptys:** `/dev/ptmx` (5:2) makes a locked pair (at most 64, then `ENOSPC`)
  and returns the master (`Obj::Ptm`); `TIOCGPTN`/`TIOCSPTLCK`/`TIOCGPTLCK`; `/dev/pts/N` (136:N,
  listed while the pair exists) opens the slave (`Obj::Pts`; locked or hung up: `EIO`). The master
  writes typed input through the slave's line discipline (`^C` ends the pair's foreground group
  only) and reads the slave's output and echo, `\n` as `\r\n` under the default OPOST|ONLCR; 4 KiB
  each way, a writer to a full side blocks (`EAGAIN` with O_NONBLOCK; a canonical line with no
  reader in sight is dropped as on the console); poll/epoll on both ends. Hang-up: the master's
  last close makes slave reads EOF, slave writes `EIO`, poll `HUP`, and clears every ctty
  pointing at the pair; once every slave description closed, master reads drain then `EIO`, poll
  `HUP`, writes `EIO`. A pair is freed when both sides are closed; a session leader's exit
  detaches its session's pty. `Linux::pty_residue()` must be 0 once every process is gone (the
  kernel desktop self-test checks it per run). Not checkpointable (`snap.rs` refuses pty fds).
- **`/dev/aetherion-logs`** (`linux-abi/logs.rs`; the complete Ring-3 ABI is
  `docs/abi/aetherion-logs.md`, self-contained: keep it in step with every change): the boot
  stick's `SOVLOGS` record files (`Linux::set_log_files`), each a fixed-size regular file (0644).
  Gated by the process's `Object::Logs` (READ to open/read, READ|WRITE to open for writing),
  re-checked in every job (`HostJob::LogRead` / `LogWrite`, the kernel's `usb::log_read` /
  `log_write`). In place only: short at the end, `ENOSPC` past it (and on `O_APPEND`), `O_TRUNC` /
  `ftruncate` -> `EPERM`, creating -> `EROFS`; a write is on the medium when it returns. Not
  checkpointable. Absent (no directory) without a served log partition.
- **`/dev/aetherion-net`** (`linux-abi/netdev.rs`, misc 10:242; the complete Ring-3 ABI is
  `docs/abi/aetherion-net.md`, self-contained: keep it in step with every change): Ring-3 lanes of
  the mesh for a user-space network service. The NIC drivers stay in the kernel (`net-keeper`); Ring 3
  maps the lane's ring (offset 0, rw-), transmit area (1<<32, rw-) and receive area (2<<32,
  **r--**), never executable, and drives the ring itself; `ENTER` kicks `net-keeper`, epoll follows the
  CQ/SQ and `net-keeper` wakes pollers (`linux::net_wake`, `LINUX` taken with `NET` dropped). Opening a
  lane needs READ|WRITE|EXECUTE on the process's `Object::Net`; the stream is minted in the
  process's agent (audited) by `net::open_user`, which also claims the ring's user roles
  (`USER_CLAIMS`, a fixed table behind a leaf spinlock); its memory is charged to the
  **personality's** agent (process agents have a zero budget) and refunded to it; the last close
  closes the stream. Lanes:
  - *Stream* (`mode` 0): PCM1 over UDP, receive area = the NIC's (zero-copy).
  - *Raw* (`mode` 1, one per NIC, beside the NIC's PCM1 receiver): whole Ethernet II frames. Sends
    need the NIC's source MAC and ARP or unfragmented IPv4 TCP/UDP/ICMP (IPv6, fragments, other
    EtherTypes and protocols -> `-EPERM`, audited with rule 0) and pass the policy + hook; frames
    for the NIC (unicast, broadcast, multicast) that no PCM1 stream claims are *copied* into the
    lane's own receive area (the NIC slot is re-posted at once). `SET_IPV4` (raw only) sets the
    NIC's mesh address and gateway MAC; the boot address comes back at close.
  `NIC_INFO` (Net READ) reports MAC, link, speed, MTU, address. `POLICY_ADD`/`POLICY_DEL` need
  WRITE and `POLICY_LIST` READ on the process's `Object::NetPolicy`: Ring 3 adds **block** rules
  only (allow -> `EPERM`, <= 32 Ring-3 rules -> `ENOSPC`) and removes only Ring-3 rules (built-in
  or kernel rules -> `EPERM`). `Linux::net_residue()` must be 0 once every process is gone.
- **`/dev/aetherion-bus`, capability scopes, directory snapshots** (`linux-abi/bus.rs`, `caps.rs`,
  `dirsnap.rs`; the complete Ring-3 ABI is `docs/abi/aetherion-bus.md`, self-contained: keep it in
  step with every change):
  - *Bus* (misc 10:243): one command record per `write`, one event per `read` (16-byte header,
    8-byte field TLVs, everything 8-aligned). `CALL` is admitted by `Bus::admit` (EXECUTE on the
    intent, validated, audited) in a `HostJob::Bus` with `LINUX` dropped (`BUS` before the
    registry); kernel intents are answered there (`ipc::kernel_answer`, no lock held, reply `i64`
    only), Ring-3 intents are queued to the serving description (`DELIVERY`, answered by `ANSWER`,
    <= 4 KiB of data). Writers `REGISTER` `app.*` intents (WRITE on the `app` namespace;
    PUBLIC or `GRANT` to a pid: `Registry::grant_copy`). The last close retires the description's
    intents as `Deferred` work (`Close::Bus`: `Bus::retire`, or `retire_orphan` once the handler
    agent is gone) and fails pending calls with `-ECONNRESET`. Limits per description: 64
    unanswered calls, 16 served intents, 256 queued events. `Linux::bus_residue()` must be
    `(0, 0, 0)` once every process is gone.
  - *Scopes* (`prctl(PR_AETHERION_CAPS)`): `LIST` (kind, rights, handle), `RESTRICT` (a narrower
    copy derived from the personality's capability replaces the process's, `EBUSY` while anything
    is derived from it; irreversible), `SET/GET_CHILD_SCOPE` (per-kind masks for forked children,
    inherited; a child's volume without WRITE makes it a reader for every kind). Child
    capabilities are always derived from the personality's, so revoking the personality's
    reaches every process. A narrowed process (or one holding non-kernel intents, or a bus
    descriptor) is not checkpointable (`EOPNOTSUPP`). `RESTRICT_DIRS` (5) and `SCOPE_PATH` (6):
    directory scopes, next bullet; `LIST` marks a scope with bit 8 of its rights word.
  - *Directory snapshots* (`'P'` 0x10-0x13 on a volume directory descriptor): one `FsJob::Snap`
    each, with the process's volume capability (create EXECUTE, list READ, rollback/drop
    WRITE|EXECUTE); AetherionFS snapshots named `u-<dir object>-<n>` after a commit, <= 64 per volume;
    rollback = `restore_subtree` + `tree_digest` check (`EBADMSG`), refused with `EBUSY` while any
    shared file cache exists. The same on NVMe (persistent) and the RAM root (volatile).
- **Directory scopes and Landlock** (`linux-abi/landlock.rs`, issue #32): a process restricted to
  directories holds one `Object::VolumeDir { volume, dir }` capability per scope (`Proc::scopes`:
  path, object, capability, READ/WRITE), each derived from the **personality's** volume capability
  (`Registry::derive_scope`, GRANT), instead of its whole-volume one (`Proc::vol` = the first scope,
  for lookups). AetherionFS decides by object (`Volume::authorize_at`: the object, or for an entry
  change its parent, must lie beneath `dir` along the canonical path, after every link: no link
  leads out, a scope follows its renamed directory, the scope's own directory is never moved or
  removed through it); metadata (`stat`, `walk`, `readlink`) is answered anywhere; whole-volume
  operations (sync, snapshots) are refused. The personality only picks the scope to present
  (`Linux::vol_cap`: the deepest lexical match) and passes it to the job: the process's own cap for
  `FsJob::Dir`/`Symlink`/`Chmod`/`Rename` (across two scopes `EXDEV`), a `scope` check before
  `FsJob::Open` / `TruncatePath` (files stay opened with the personality's capability), every file
  a `LoadJob` reads (program, `#!` and ELF interpreters) READ in a scope. Landlock ABI 3
  (`landlock_create_ruleset` 444 with the VERSION flag answers 3, `landlock_add_rule` 445
  `PATH_BENEATH`, `landlock_restrict_self` 446; ABI 4+ fields `E2BIG`) folds access bits into
  READ (`READ_FILE` + `READ_DIR` on a directory; `EXECUTE` decides only alone) and WRITE (every
  handled write bit for the rule's kind): a partial grant in a class is none, an unhandled class is
  given everywhere; layers intersect (`landlock::intersect`, at most 16), `PR_AETHERION_CAPS`
  `RESTRICT_DIRS` is the same layer from `(fd, rights)` pairs. Inherited by `fork` (masked by the
  child scope), kept by `execve`; a failed derivation leaves the process with **no** volume
  capability (fails closed). Deviations (documented in `landlock.rs` and the bus ABI doc): the
  whole process is restricted, `/proc` `/sys` `/dev` are not scoped, descriptors opened before
  keep their access, an `O_PATH` open needs READ in scope. Restricted processes are `narrowed`
  (not checkpointable).
  `prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)` / `PR_GET_NO_NEW_PRIVS` (issue #39) answer as Linux's
  (`arg2` exactly 1 / 0, `arg3..arg5` 0, else `EINVAL`): a per-process flag (`Proc::no_new_privs`;
  Linux keeps it per thread, inherited by new threads), never cleared (not by a checkpoint rewind
  either), inherited by `fork` / `clone`, kept by `execve`, shown as `NoNewPrivs:` in
  `/proc/<pid>/status` and carried by checkpoints. With no set-uid programs or file capabilities
  it changes nothing else, and `landlock_restrict_self` does not require it: every process is uid 0,
  and Linux lets a `CAP_SYS_ADMIN` holder restrict itself without the flag.
- **Persistent `/data`** (issue #27c-1; `jobs.rs` `run_fs`, `files.rs` `path_at`, `tests_data.rs`): when
  the kernel serves the boot stick's `SOVDATA` volume (`Host::data_volume` / `Host::data`), `/data` is
  a fixed mount of a **second AetherionFS volume**. The personality holds `Config::data`, each process
  `Proc::data` (capability kind 14 `DataVolume`, delegated as the volume's: READ|WRITE|EXECUTE for
  writers, READ for readers, masked by the child scope). Jobs route by the capability's object
  (`names_data`: a `Volume`/`VolumeDir`/`File` of the data volume), strip the `/data` prefix, and a
  non-nested job naming a `/data` path is refused (`EACCES`) as a fail-safe. Object numbers of `/data`
  carry `jobs::DATA_OBJ` (bit 62) inside the personality, so caches, record locks, busy maps and
  backings never mix the volumes; `stat` reports `st_dev` 0x0802 (root 0x0801) and untagged inode
  numbers, `getdents` the same numbers; `ls /` lists `data`, `/proc/mounts` the mount. `path_at`
  walks across the mount: on the root `data` is a mount point; on `/data` an absolute link target or
  `..` at its root escapes (`Walked::Escape`, cherub-fs `walk_nested`) and the walk continues on the
  root (at most 40 links in all). `rename` across the volumes -> `EXDEV`; `sync` / `syncfs` and power
  transitions commit both; programs run from `/data` (READ on the process's kind-14 capability);
  directory snapshots there snapshot the `/data` volume. Landlock and `RESTRICT_DIRS` always give
  `/data` a scope of its own (what the layers allow at `/data`; scopes under it derive from
  `Config::data`), and `RESTRICT(14)` narrows only those. **Deviation:** a Win32 file handle on
  `/data` derives from the process's root volume capability (opening it is still gated by kind 14).
  Without a data partition no kind-14 capability exists and `/data` is whatever the root holds there.
- **`/dev/aetherion-data`** (`linux-abi/datadev.rs`, misc 10:245, issue #27c-2; the complete Ring-3
  ABI and the format-3 key layout are `docs/abi/aetherion-data.md`, self-contained: keep it in step
  with every change): unlocks an encrypted `/data`. While locked (`Linux::set_data_locked`, from
  `data::locked()`) `cfg.data` and the kind-14 capabilities exist but `/data` paths answer `ENOENT`
  (the host has no volume to run on), `ls /` and `/proc/mounts` leave it out (`data_visible`).
  Opening needs **EXECUTE on the process's kind-14 capability**, which only kernel-started writers
  hold: `child_limits` strips EXECUTE from kind 14 for every forked child (so children also cannot
  snapshot `/data` directories). `read` (>= 16 bytes) = state (0 none, 1 locked, 2 unlocked, 3 plain),
  failures, retry ms (`Host::data_status`, lock-free). `write` = one command `u32 1, u32 n,
  passphrase` (1..=1024 bytes, exact length, else `EINVAL`), capability re-checked, then quick
  `EAGAIN` / `EALREADY` / `ENODEV` (skipped on the replay that serves the job, whose attempt changed
  the status), then `HostJob::DataUnlock` (`Host::data_unlock`, `LINUX` dropped): `EKEYREJECTED`,
  `EAGAIN`, `ENOMEM`, `EINVAL` (lock header over the caps), `EIO` (does not mount). The passphrase is a
  `datadev::Passphrase` (wiped on drop, redacted `Debug`, constant-time `Eq`) in the job, and the
  gathered write buffer is wiped. Every attempt past the capability check is audited
  (`DataUnlocked` / `DataUnlockDenied`) in the caller's and the personality's chains. Success sets
  `data_locked = false` after the job (the call's last).
- **`reboot`** (`linux-abi/power.rs`): magic checked first (`EINVAL`), then EXECUTE on the
  process's `Object::Power` (`EPERM`, logged); RESTART/HALT/POWER_OFF run as a job: the kernel
  commits the volume (a failed commit refuses with `EIO`), then `frame::power` (soft-off with the
  DSDT/SSDT `\_S5_` sleep types from `seraph_hal::acpi::parse_s5`; none -> halt). CAD_ON/OFF are
  accepted no-ops.
- **`/dev/dri`** (`linux-abi/drm.rs` over `seraph_gpu::kms`): `card0` (primary) and `renderD128`
  are gated by the process's `Object::Gpu` capability (attenuated from the personality's at
  spawn: READ opens/queries, WRITE creates buffers/framebuffers and mode-sets, EXECUTE submits
  3D). The first primary writer is DRM master; mode setting and DIRTYFB are master-only; the
  render node has no KMS. Ioctl sizes are checked exactly against the uapi layouts; every
  decision is the KMS core's. Each ioctl is one GPU job. `PAGE_FLIP` (master, `EBUSY` while one
  is pending) and `WAIT_VBLANK` (relative/absolute, NEXTONMISS, blocking or as an event) run on a
  synthetic vblank clock per CRTC (period 1e9 / the mode's refresh, epoch = the personality's first
  spawn): completion events (`DRM_EVENT_FLIP_COMPLETE` / `DRM_EVENT_VBLANK`) are queued with their
  due time; the card fd reads them (blocking or `O_NONBLOCK`) and polls readable once one is due.
  The same on VirtIO-GPU and the GOP fallback.
- **`/dev/ntsync`** (`linux-abi/ntsync.rs` over `ophanim_agent::ntsync`, Linux's ntsync uapi):
  gated by the process's `Object::NtSync` capability, re-checked on every ioctl (READ = open,
  wait, `*_READ`; WRITE = create objects, release/unlock/kill, event set/reset/pulse). Waits
  never spin and never leave the kernel: an unsatisfiable wait is queued and returns
  `Ret::Block`. The thread that changes an object acquires it for the queued waiters under
  `LINUX` (wait-all waiters first, atomically) and wakes them. An abandoned mutex gives
  `EOWNERDEAD` with the mutex acquired. A dying thread's queued wait goes with it; objects are
  refcounted by descriptors and queued waits.
- **Bypass lanes** (`linux-abi/lanes.rs`): `/dev/nvme-lane` (misc 10,240; `Object::BlockLane`:
  READ = create, read and flush, WRITE = write) and the DRM private ioctl `0x40` on
  `card0` (GPU WRITE) create a lane fd. That fd holds a `dominion_ring::IoRing` owned by the
  personality's agent (user mapping = `UserClaim` submit + reap, kernel = `Server`) and a
  `SharedMemory` data area. Rules:
  - Both mappings are `MAP_SHARED` rw-, **never executable**, and cannot be mprotect'ed or
    mremap'ed.
  - The ring is never in a device domain. A block data area is mapped rw- into the NVMe
    domain at its first `ENTER`, with an r-- PRP table page; GPU lanes carry only flush
    rectangles of the client's own framebuffers.
  - Each `ENTER` re-checks the capability and runs the whole batch as one job, under an
    exclusive server check-out (a concurrent `ENTER` gets `EBUSY`). Every SQE is validated
    alone (bad ones complete with an errno; the rest still run). Block I/O goes only to the
    lane namespace, never the AetherionFS one.
  - Teardown (last close, or the first `ENTER` after a revocation, which then answers
    `EACCES` from then on): destroy the ring (endpoints revoked), unmap the data area from the
    IOMMU domain (IOTLB invalidated), and only then free the memory, as `Deferred` work.
  - `Linux::lane_residue()` must be `(0, 0)` after every process is gone.
- **AI memory (`dominion-kv` + `kernel/kv.rs`):**
  - An allocation is in exactly one state: hot (pages + a device window), warm (pages), cold
    (an NVMe extent + per-page keyed BLAKE3 digests, no pages) or lost. Every move is all or
    nothing: the old state is released only after the new one is complete (a hot -> warm move
    has its pages back only once `unmap_window` returned, i.e. the IOTLB invalidation completed;
    a cold restore verifies *every* page before the allocation becomes resident).
  - A digest mismatch on restore makes the allocation **lost** (`KvError::Corrupt`, -EBADMSG on
    the bus, `KvCorrupt` audited) and frees its extent; it never hands back unverified data and
    never kills the owner. Digests are keyed with a per-boot random key and bound to (allocation,
    epoch, page index), so swapped or replayed pages fail too.
  - Residency is charged to the pool owner's budget (hot -> `VramBytes`, warm -> `MemoryBytes`;
    cold is free) before the move and refunded after it; a move the budget refuses does not
    happen (hot -> cold directly if RAM is refused). Pinned allocations (accelerator jobs) never
    move; parked ones (`kv.evict`) are never auto-restored.
  - The governor is the only thing that changes capacities. A DRM master is a foreground
    workload: hot capacity 0, warm `WARM_FOREGROUND_BYTES`, gaming cores reserved for its agent;
    the master gone -> cores released, capacity back (`VRAM_BYTES` minus graphics buffers), caches
    restored most recently used first. Readers of an evicted allocation wait (`kv::read_wait`).
  - KV pages are kernel-only `SharedMemory`: never mapped into Ring 3. The hot window is rw- in
    the GPU's IOMMU domain only (no resource or scanout uses it); cold I/O maps pages into the
    NVMe domain only for the transfer (one IOTLB invalidation each way).
- **Accelerators (`dominion-npu` + `kernel/accel.rs`):** a job is admitted only if every queued
  and running job on its device still meets its deadline (or it is `best_effort`); its cost is
  charged to `AccelMicros` up front. Devices never run under the registry lock (refunds are
  queued and settled after). The executor sets its own `sched::set_urgency` to the earliest
  pending deadline, so device and CPU deadline work share one EDF clock. A finished-late job is
  audited `AccelMissed`. Results belong to the submitting agent only.
- **Gaming cores (`ophanim-agent::cores` + `sched.rs`):** a reservation is whole cores of one L3
  domain (V-Cache domains first), never CPU 0. While it is active, only the foreground agents'
  threads (and home contexts) run on reserved CPUs: background threads are never placed or
  stolen there, are moved off when they yield or are preempted, and pinned ones are re-pinned to
  an open CPU and put back at release. Open CPUs do not steal a reserved CPU's foreground thread
  unless that CPU has two or more queued (`cores::keeps`). `GamingStats::bg_reserved` must stay 0.
  Kernel threads are cooperative: a background kernel thread must block, not only yield, or it
  starves its CPU's home context. Kernel threads also run with interrupts off, so a thread that
  only yields never acknowledges a TLB shootdown: any CPU unmapping meanwhile (freeing a dead
  thread's stack) waits for it while holding `VM`, and so does every CPU that then needs `VM`
  (the desktop self-test's backlog writers once hung the screen test that way).
- **Measured boot + attestation (`ophanim-attest` + `kernel/attest.rs`):**
  - PCR 8 = kernel image (one event, `pcr::KERNEL_EVENT`; its value is
    `ophanim_attest::pcr::kernel_pcr(text+rodata)`, published by `cargo xtask repro`), 9 = Ring-3 programs (each distinct (path, SHA-256) once, measured by the
    personality's load job *before* the program runs), 10 = security invariants (fixed statement
    order: IOMMU, kernel W^X walk, NX/SMEP/SMAP, framekernel, confidential computing), 11 = AK + key
    source. Every event is in the log; measurements are deduplicated so steady-state runs do not
    grow it. With a TPM the bank mirrors every extend into the hardware PCRs; without one it is a
    deterministic software bank (flag `SOFT_PCR`). A verifier must be able to replay the log to
    the quoted PCRs (`Quote::check_log`).
  - Quotes are signed with the ML-DSA-65 AK under context `ophanim-attest/quote/v1` and bind the
    verifier's nonce, the PCRs, the log length/digest and the `SecurityState`. Verification order
    is fixed: wrong key (`-EKEYREJECTED`), bad signature (`-EBADMSG`), wrong nonce (`-ESTALE`),
    then inconsistency. Never sign anything else with the AK; never expose a signing oracle.
  - `attest.*` intents: READ on `Object::Attest` (by handle); refusals audited `AttestDenied`.
    Quotes for bus clients wait in the `Outbox` (a few per agent) and are handed out once.
  - Machine key, AK seed and DRBG seed are never logged, quoted or written anywhere but TPM NV.
    They travel as `cherub_crypto::secret::Key32` (`AttestConfig::seed` / `ak_seed`,
    `attest::machine_key()`, `storage::volume_key()`): wiped when dropped. Keep new key material in a
    `Secret` (or wipe it with `secret::wipe`); never `Clone` one into a plain array that outlives it.
- **Sealed game enclaves (`linux-abi/attest.rs`):** `/dev/aetherion-attest` (misc 10,241) is a
  `/dev/tpm0`-style command/response file (write a command, read its reply), so safe Ring-3 code
  needs no `ioctl`; every command re-checks the process's `Object::Attest` capability (READ;
  `SEAL` needs EXECUTE) and runs as a job. `SEAL` gives the process a session (its own ML-DSA key,
  claimed in its quotes with its pid and program digest) and marks its **address space** sealed:
  `fork` copies stay sealed, `execve` and exit end the session (`Close::Unseal`, deferred). Another
  address space can never read, write, debug or inspect a sealed one: `process_vm_readv/writev`
  and `ptrace` -> `EPERM`, `/proc/<pid>/{mem,maps,environ}` -> `EACCES` (writing `mem` included),
  each audited `EnclaveDenied` in the caller's chain *and* the personality's (which outlives
  processes). The ML-KEM secret of a quote goes only to a sealed caller. Hardware backing
  (SEV-SNP / TDX) is detected and flagged (`ENCLAVE_HW`), never assumed.
- **HID provenance:** input is stamped with the TSC by `attest-keeper` as the source delivers it
  (monotonic `Stamper`; a queuing source such as USB reports each event's *arrival* TSC through
  `HidSource::poll_timed`, taken by `usb-keeper` right after it read the event ring) and routed only
  to the *focused* sealed session (the latest seal); it
  leaves the kernel only in batches signed with that session's key, hash-chained and sequence
  numbered. There is no path to inject input as hardware: `HID_INJECT` (and any forged batch)
  -> `EPERM` / `-EBADMSG`, audited `HidSpoofDenied`. Without a session, input is dropped.
- **Kernel extensions (`power-ext` + `kernel/ext.rs`):**
  - Extensions are WebAssembly, never native code: nothing runs before the whole module is
    verified, and the supported subset is the integer core (no floats, tables, SIMD, threads).
    Interpretation only (no JIT, nothing executable is ever produced).
  - Every invocation has fuel (the extension's load-time limit caps any request); running out
    traps (`-ETIME`, `ExtTrapped`) deterministically. `ext-keeper` runs invocations in `SLICE` fuel
    slices and **blocks** between slices with `EXT` dropped, so an infinite loop never hangs a
    CPU or starves its home context. A paused invocation owns its extension (`busy`): nothing
    else runs it until it finishes, traps or is abandoned.
  - Linear memory is a bounds-checked byte vector (`u64` arithmetic); host functions copy in
    and out of it through checked accessors, never by pointer.
  - Authority: `ext.load` needs WRITE on `Object::ExtRuntime`; host imports need an
    `Object::ExtHost(classes)` capability with EXECUTE, checked at load *and* on every host call
    (revoking it stops calls at once: the call traps, `ExtDenied` in the loader's chain); an
    `Object::Extension` capability (EXECUTE invoke, WRITE unload) is a child of the runtime
    capability, so revoking that unloads everything loaded through it (`ext-keeper` sweeps). Every
    outcome is audited in the sender's chain.
  - Hooks run synchronously in the caller's context, each extension bounded by its own fuel:
    `filter` fails closed (a trap or a busy extension drops the event), `observe` fails open.
- **Checkpoints (`ophanim-snap` + `linux-abi/snap.rs` + `kernel/snap.rs`):**
  - **Freeze** parks every thread of the process at a precise point: at syscall entry (the
    call is rewound, RIP - 2, and re-issued on resume: `Parked::restart`) or at a preemption /
    fault exit (the kernel thread holds in `Step::Wait`). Nothing of a frozen process runs; a
    freeze that does not complete in time thaws and answers `-EBUSY`.
  - Capture refuses what it cannot own: a sealed (enclave) address space (`-EPERM`; an enclave
    is never inspected), an address space shared with another process (vfork) and DRM / lane /
    ntsync / attest descriptors (`-EOPNOTSUPP`). Held open file
    descriptions are reference-counted by the checkpoint (`checkpoint_holds()` is 0 when none
    exist). Pages are copied into kernel-only frames (never mapped into Ring 3) and charged to the
    creator's `MemoryBytes` budget (refunded on drop); file-backed pages not filled yet are read in
    for the copy (`for_each_page`'s filler, `linux::fill_pages`), the process itself unchanged.
  - **Integrity:** every page's keyed BLAKE3 digest is bound to (checkpoint id, address,
    protection) and a manifest MAC covers everything else, under a per-boot random key (a
    checkpoint never outlives the boot). Restore and fork verify *everything* first; any
    mismatch is `-EBADMSG`, audited `SnapTampered` with the section, and changes nothing.
  - Registers come back only through `UserContext::from_image` (frame-validated). Restore
    keeps the tids, replaces the threads, address space, descriptors and process state; stale
    kernel threads of the old image notice they no longer own their tid and exit. Fork creates
    a new, auto-reaped process from the image without touching the volume.
  - A scoped checkpoint takes an O(1) AetherionFS snapshot (`snap-<id>`) and a `tree_digest` of
    the scope; restore rewinds only that directory (`restore_subtree`, one commit, the directory
    must be the same object in snapshot and live tree) and checks the digest (mismatch ->
    `SnapTampered`, section `fs`). Snapshot needs EXECUTE on the volume capability, rollback
    WRITE | EXECUTE; files outside the scope are never touched.
  - Authority: `snap.create` needs WRITE on `Object::Snap`; a checkpoint is an
    `Object::Checkpoint` (EXECUTE restore/fork, WRITE drop) derived from it, so
    revocation drops every checkpoint (`snap-keeper` sweeps: frames, holds and the volume snapshot are
    released).
- **Native Win32 fast paths (`virtue-win32` + `linux-abi/win32.rs`):**
  - Two syscalls outside the Linux numbering reach the dispatcher directly: `WIN32_IMPORT`
    (0x5732_0001: dll, symbol, signature hint -> slot; names validated strictly) and
    `WIN32_CALL` (0x5732_0002: slot, args array, `argc | VALUES_ONLY`). With `VALUES_ONLY` a
    native that would write through an argument is refused (`STATUS_INVALID_PARAMETER`);
    shims never touch process memory.
  - Every handle is a capability derived from the process's NT-sync, volume or GPU capability
    and re-checked on use: revoking the parent disables every handle at once. Refusals are
    counted and audited `Win32Denied`.
  - NT waits are the kernel NT-sync engine's (queued, `Ret::Block`, never spinning). QPC is
    10 MHz from the TSC, monotonic. Virtual memory goes through the process's `Mm`: W^X is
    absolute (RWX allocations and protections -> `STATUS_DYNAMIC_CODE_BLOCKED`). Files are
    AetherionFS open file descriptions (volume work is a job; `\??\Z:\` is the root). DXGI
    present / submit go through the process's GPU lanes.
  - An unknown symbol is a structured `MissingSymbol { dll, symbol, signature_hint }`, audited
    `Win32Missing`: without the soft-start service the call returns
    `STATUS_ENTRYPOINT_NOT_FOUND`; with it the thread blocks (`Wait::Symbol`) and one
    `AdaptEvent::Missing` is queued (a re-issued or restarted call queues none).
  - While a shim is on trial the process is **sandboxed**: a fault it does not handle (one that
    would kill) or an exit request freezes and parks it (never kills it), a shim trap blocks the caller; each is an `AdaptEvent`.
    Leaving the sandbox thaws a contained process (a held exit then completes).
  - Checkpoints carry the Win32 state (personality `STATE_VERSION` 5; 3 added MDWE and the
    `membarrier` registrations, 4 the pending signals, 5 `no_new_privs`: imports, allocations,
    handles, sync-object states, file offsets; lane handles -> `-EOPNOTSUPP`), never per-process
    shim bindings: a rewind drops the trial shim. `Linux::win32_residue()` must be `(0, 0)`
    once every process is gone.
- **Soft-start (`virtue-adapt` + `kernel/adapt.rs`):**
  - Pipeline per case (one per process, others queued): checkpoint (freeze, capture through
    `snap` with an AetherionFS snapshot of the working directory, thaw) -> `adapt.missing_symbol`
    (names, case and attempt only: never a pid, path or memory) -> `adapt.install_shim` ->
    trial in the sandbox -> promote (clean exit, or a quiet `POLICY.window_ns`) or roll back (fault,
    fuel trap, capability refusal, bad exit: the process and its directory are rewound to the
    pre-shim checkpoint and the shim retired) -> after `max_attempts` or `wait_ns`, give up
    (`STATUS_ENTRYPOINT_NOT_FOUND`). A rewind that fails kills the process.
  - Shims are fuel-metered Wasm (no imports, `shim` export with the hint's arity) or registered
    safe-Rust `NativeShim`s, verified against their signature test vectors in a throw-away
    instance before binding; they run in personality jobs, never under `LINUX` or the registry.
  - Authority: install needs WRITE on `Object::Adapt` and mints `Object::Shim(id)` as its
    child (revoking the service capability retires every shim through it: `adapt-keeper` sweeps);
    export needs EXECUTE on the shim (the opt-in), and only a promoted shim exports; retire
    needs WRITE. Every outcome is audited (`AdaptShimInstalled`, `AdaptRolledBack`,
    `AdaptPromoted`, `AdaptExported`, `AdaptRetired`, `AdaptDenied`).
  - Bundles hold only the verified shim (Wasm custom sections stripped), its DLL / symbol /
    hint and its test vectors, in a canonical encoding; sealing refuses any registered
    identifier (the AK fingerprint, every program path, working directory, name and argument of
    a process that hit a case; ASCII and UTF-16) and signs a BLAKE3 digest with a **fresh**
    ML-DSA-65 key per bundle (from a ratcheted secret seed: never the AK, which would identify
    the machine). Bundles wait in the sender's outbox and are handed out once.
- **Hypervisor (`seraph-hv` + `kernel/hv.rs`):**
  - Backends: AMD-V (`frame::svm`) when the CPU has SVM with nested paging, else the
    deterministic emulated vCPU (a VM may ask for it). VT-x is **detection and structures only**:
    Intel hosts run the emulated backend. Both backends run the same guest bytes and must agree on
    every guest-visible result.
  - Guest RAM is `SharedMemory` regions in a `GuestMemory`: r--, rw- or r-x, never rwx, below
    4 GiB, never in the MSI window, never overlapping; MMIO windows are never mapped (every access
    traps and is forwarded). A guest reaches exactly its own pages.
  - Every exit leaves the vCPU at the trapping instruction; `Vm::handle_vmexit` decodes it from
    guest memory and checks it against the exit before emulating. Anything unexpected (fetch/write
    outside its RAM, unknown port, exception, CR/MSR write) stops the VM for good (`Faulted`,
    `-EFAULT`, `HvFault` audited).
  - Passthrough is VFIO-style: refused without an enforcing IOMMU (and twice: a function is
    assigned to one VM at most); a fresh domain maps exactly the guest's RAM at IOVA = GPA
    (read-only regions read-only to the device), attached *before* bus mastering; the BAR is never
    mapped into the guest. Faults are attributed to the VM (`HvDmaBlocked`). Release is reverse
    order. Candidates are only classes no host driver binds (0x00 non-VGA, 0x12, 0xFF).
  - Authority: `hv.create` needs WRITE on `Object::Hypervisor` (guest RAM charged to
    `MemoryBytes`) and WRITE on the `Object::PciDevice` it assigns; the `Object::Vm` is the
    hypervisor capability's child (revoking it destroys every VM: `hv-keeper` sweeps); `hv.run`
    EXECUTE, `hv.destroy` WRITE. A run is bounded by an exit budget (`-EAGAIN`) and `hv-keeper` blocks
    on every host interrupt and `YIELD` hypercall.
- **Streaming mesh (`power-net-mesh` + `kernel/net.rs`):**
  - NICs attach like the GPU: refused without an enforcing IOMMU (VirtIO-Net also without
    `ACCESS_PLATFORM`), fresh default-deny domain *before* bus mastering, MSI-X (the RTL8125 falls
    back to MSI); shutdown resets the device before its areas are unmapped. The domain only ever
    holds the queues / descriptor rings, the driver's transmit pages and the NIC's receive area.
  - The mesh is generic over `NicDriver` (`Mesh<HwNic>` in the kernel). Receive slots are posted
    at `lane::RX_FRAME` (16) bytes into the slot: VirtIO-Net writes its 12-byte header just before
    it, the RTL8125 DMAs the frame there directly (16-byte aligned); keep `RX_FRAME >= HDR_LEN`
    and a multiple of 16 (const-asserted). The RTL8125 driver keeps fixed per-index tables (never
    a map: ordering drift showed up as false leaks), validates every RX descriptor (FS|LS, no
    error, 14..=1514 bytes after the FCS, never longer than the posted buffer) and reads the link
    from PHYstatus (the boot log and the inventory show it).
  - **Receive is zero-copy:** the device DMAs into the NIC's receive area (64 × 2 KiB slots,
    mapped rw- in its domain) and only the one receiving stream of that NIC gets the slot through
    its lane (one receiver per NIC: a second is `-EBUSY`). A slot is zeroed before every re-post,
    so no stale payload leaks to the next frame. Dropped or refused packets never reach a lane.
    A raw lane is the exception that copies: its receive area is its own (kernel-written, never in
    a device domain), so the NIC's slot goes back to the device before the client recycles.
  - **Transmit is copy-once:** a lane `OP_SEND` slot is sealed and copied into the driver's DMA
    page, and the policy judges exactly those bytes, before the descriptor is published (no TOCTOU
    with the client's area). A blocked send completes `-EPERM` and is never DMA'd.
  - **Blackhole:** the policy is first-match over direction, remote prefix, ports, protocol and an
    ASCII case-insensitive payload pattern; the five built-in outbound rules (OTLP 4317-4318, StatsD
    8125-8126, Zipkin 9411, `telemetry`, `analytics/collect`) cannot be removed. Then the
    `power-ext` filter hook runs with `NET` **dropped** and fails closed. Every drop is audited
    `NetBlocked` (rule id, `u64::MAX` for the hook) in the stream owner's chain, the `net` agent's
    for packets of no stream.
  - **Sessions:** PCM1 frames carry a stream id, sequence number and a monotonic TSC timestamp
    from the HID `Stamper` clock. The handshake is ML-KEM-768 in-band; keys come from BLAKE3
    `derive_key` over the shared secret, the transcript and the PSK, one per direction, with keyed
    BLAKE3 encrypt-then-MAC. Without a PSK a session has passive confidentiality only (an active
    MITM is possible): authentication needs the PSK. Replays, clock regressions and downgrades
    (a plaintext frame on a keyed session) are refused, audited `StreamRejected`.
  - Authority: `Object::Net` READ = status, READ|WRITE|EXECUTE = open a stream; policy edits need
    WRITE on the separate `Object::NetPolicy` (Net rights cannot edit it; through
    `/dev/aetherion-net` only block rules, see above). A stream is an
    `Object::Stream` derived from Net (READ status, WRITE close) and its lane's `Object::Ring`
    capability is the stream's child, so revoking Net closes every stream (`net-keeper` sweeps). Lane
    memory is charged to `MemoryBytes`.
- **USB (`seraph-usb` + `kernel/usb.rs`):**
  - Controllers attach like NVMe (IOMMU first, fresh domain, then bus mastering, then rings); the
    domain holds only the DCBAA, scratchpads, rings, contexts and HID buffers (the self-test checks
    the count against the driver's). Detach is reverse: halt + HCRST (the controller forgets every
    pointer), pages freed, interrupts masked + freed, bus mastering off, domain dropped.
  - Firmware handoff: OS-owned set, up to 1 s for the BIOS to let go, then forced; SMI enables
    cleared with Linux's mask and pending SMI events acknowledged.
  - Every wait is bounded by the clock (`usb::clock` falls back to a counter without a calibrated
    TSC); a command that times out marks the controller *broken* (nothing more is sent). A
    stalled endpoint is reset and its dequeue pointer moved past the abandoned TRBs. PORTSC writes
    never set PED (RW1C: it would disable the port) and keep only PP/PIC/wake bits.
  - Only HID interfaces are configured. Boot interfaces: keyboard 8-byte reports diffed into
    Linux key codes through Linux's `hid_keyboard` table (usages past 0x65 included: F13..F24 =
    183..194; a Copilot key is the chord LMeta + LShift + F23), error rollover ignored, typed text
    from `hid::typed`: US layout, Ctrl+letter as its control character 0x01..0x1a,
    Ctrl+`[`/`\`/`]` and Esc as 0x1b/0x1c/0x1d/0x1b; a character typed with Alt held is marked
    (`Input::alt`), and keys without a character reach the terminal as their Linux key code
    (`virtue_linux::keymap`: cursor, edit and function keys as Linux's console sequences). Mice: buttons + relative motion + wheel.
    A boot mouse's report descriptor is read first (as Linux reads every mouse): when
    `report::parse_mouse` finds a report with relative X and Y, the interface gets
    SET_PROTOCOL(report) and is decoded through that layout (a leading report ID, 12/16-bit axes,
    buttons anywhere; other report IDs on the interface ignored), because many gaming and
    wireless mice keep sending report-protocol reports after SET_PROTOCOL(boot) (read as boot
    reports, a click becomes motion right and X becomes Y). No descriptor, a malformed one or an
    absolute pointer: SET_PROTOCOL(boot) and the 3/4-byte boot layout. evdev still reports three
    buttons.
    Report-protocol interfaces (after SET_CONFIGURATION: GET_DESCRIPTOR(Report), at most
    `MAX_REPORT_INTERFACES` per device, a second Configure Endpoint) are kept only when
    `report::parse_consumer` finds Consumer-page (0x0C) keys, and only seven are read: Mute,
    Volume Down/Up, Next/Previous Track, Play/Pause and AL Context-aware Desktop Assistant
    (0x1CB -> KEY_ASSISTANT 583, the Copilot key's report-protocol form); they arrive as keyboard
    keys on event0. A malformed, oversized or key-less report descriptor releases that interface
    only. Other devices are listed and their slots released. Unplugging releases held
    keys and buttons first.
  - **Mass storage:** with `Config::storage` (the kernel sets it), a Bulk-Only SCSI
    interface (class 8 / 6 / 0x50, alternate 0) of a device without HID interfaces gets bulk IN + OUT
    rings, a command page and 16 buffer pages, then Get Max LUN, INQUIRY (direct-access only),
    TEST UNIT READY (retried up to 10x with REQUEST SENSE: sticks come up with a UNIT ATTENTION),
    READ CAPACITY(10), (16) past 2^32 blocks; block sizes 512..=4096. `read_blocks(id, lba, buf)`
    bounds-checks the range before sending anything and uses READ(10), READ(16) past 32-bit LBAs.
    A stalled data or status stage is cleared on both sides (Reset Endpoint + Set TR Dequeue, then
    CLEAR_FEATURE(ENDPOINT_HALT): both reset the toggle) and the status read; a bad or mismatched
    CSW, a phase error, a residue on a read, a stalled CBW or a timeout gives the disk up (both bulk
    endpoints stopped, nothing more sent; no Bulk-Only reset recovery yet). A disk id is never
    reused, so a stick pulled and plugged in again is a new disk (and an old `WriteWindow` gets
    `NoDevice`). **Writes go only through a `WriteWindow`** (`write_blocks` WRITE(10)/(16),
    `sync_cache` SYNCHRONIZE CACHE(10), ILLEGAL REQUEST there counts as synchronized; no FUA): the
    range must lie inside one extent before anything is sent, a short write or residue gives the
    disk up. The kernel builds exactly one window, for the uniquely identified boot disk's `SOVLOGS`
    record files (see `usb::init` above), and a second one for its `SOVDATA` partition (exactly the
    partition's whole 4 KiB blocks, `/data`); never widen either to metadata, another partition or
    disk, and never add a third.
  - **Hubs (USB 2.0 class 9):** a device is keyed by `Topo` (root port + 20-bit route string, 4 bits
    per tier, at most five tiers; hub ports 1..=15 only: a hub with more powers and uses 1..=15 and
    logs the rest unpowered; a sixth tier is `TooDeep`). Bring-up order (real hubs stall class
    requests before configuration): Address Device -> SET_CONFIGURATION -> hub descriptor (0x29)
    -> SET_INTERFACE(alt) for Multi-TT (a high-speed hub with `bDeviceProtocol` 2 and an MTT
    alternate; a stall falls back to Single-TT) -> Configure Endpoint with the slot context's Hub,
    Number of Ports, TTT (high speed only) and MTT -> PORT_POWER on every used port, wait
    max(`bPwrOn2PwrGood` x 2, 100) ms -> scan. A connected port is debounced (100 ms), reset
    (bounded 500 ms, 10 ms recovery) and its device set up like a root port's. TT: a low/full-speed
    device behind a high-speed hub gets (that hub's slot, its port, the hub's MTT); a full-speed hub
    passes its own TT (and MTT) on; nothing behind a full-speed hub on a root port has one. The
    status-change endpoint keeps one TRB in flight; its bitmap marks the hub and ports dirty and they
    are handled after the event loop (GET_STATUS, change bits cleared, over-current only counted
    and logged: no bus-power budgeting), synchronously in `usb-keeper`. A disconnect (or a new connection
    over a recorded device) tears the subtree down deepest first: held keys/buttons released (boot
    and Consumer), slots disabled, pages freed. A hub that fails during its scan takes what was
    attached behind it down first. SuperSpeed hubs are listed only (`USB3 hub (listed only)`).
    QEMU's xHCI keeps only Context Entries of a Configure Endpoint's slot context (real controllers
    apply the hub fields, as Linux relies on), so the self-test reads the driver's given context
    (`given_slot_context`) for them; QEMU's usb-hub is full speed only and its xHCI ignores TT
    fields, so the high-speed / TT paths are covered by host tests only.
  - Input reaches `HID_QUEUE` (bounded, oldest dropped; `attest-keeper` drains it only while a sealed
    session has the focus), the Linux personality (`usb::to_linux`: evdev events on
    `/dev/input/event0` keyboard / `event1` mouse, each device's run closed by `SYN_REPORT`, and
    typed text for the terminal, Backspace as DEL; taken by `usb-keeper` with `USB` dropped) and, after
    boot, the console echo. Never the personality or the echo while a sealed session has the
    focus: its input goes only to it.
- Workspace has **zero external dependencies**. Adding one needs justification
  and must be `no_std`, audited, and must not bring `unsafe` into a non-frame crate's
  own source. (`user/linux-test` is not in the workspace: it uses Smithay's `drm` crate so
  its own source stays `forbid(unsafe_code)` while it issues DRM ioctls and mmaps; it also uses
  ophanim-attest/cherub-crypto by path.) Crypto is in-tree (`cherub-crypto`): never add a
  crates.io crypto crate.
- Toolchain is pinned in `rust-toolchain.toml`; bump it deliberately in its own change.

## Dev environment (current)
Ubuntu 26.04 on WSL2 · QEMU 10.2 · OVMF at `/usr/share/OVMF/OVMF_{CODE,VARS}_4M.fd`
· xorriso 1.5.6 · Limine 8.7.0 · musl-dev 1.2.5 (`/usr/lib/x86_64-linux-musl/libc.so`: every Linux
image ships it as ld-musl for `/bin/musl-dyn`; `sudo apt install musl-dev`, or point `MUSL_LIB` at a
directory holding a musl `libc.so`). If `/dev/kvm` is not accessible xtask falls back to
TCG (`-cpu max`); fix with `sudo usermod -aG kvm $USER` then `wsl --shutdown`.
Overrides: `LIMINE_DIR`, `OVMF_CODE`, `OVMF_VARS`, `QEMU`, `MUSL_LIB`.
