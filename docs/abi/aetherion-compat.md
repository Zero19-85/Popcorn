# WoW64 compatibility — Ring-3 ABI

Status: new in Aetherion v4.3.0. This document is the whole interface: a
client (Sovereign OS's `virtue-compat` processes, Wine 11 in pure WoW64 mode)
can be written from it alone, without reading or linking any Aetherion crate.

Aetherion is a 64-bit kernel with a Linux x86-64 personality. It has no
i386 personality. What it offers is what Wine's *pure* WoW64 needs from
Linux: 32-bit code runs in a 64-bit process, on Linux's selectors, and makes
its system calls through the 64-bit side. Everything below matches Linux
x86-64 unless it is listed as a deviation. Every deviation is a refusal,
never a different success.

## 1. Segments (PUI-41)

### 1.1 Selectors

| selector | what                                                            |
|----------|-----------------------------------------------------------------|
| `0x23`   | 32-bit user code (compatibility mode), base 0, limit 4 GiB      |
| `0x2b`   | user data / stack, base 0, limit 4 GiB                          |
| `0x33`   | 64-bit user code                                                |
| `0x63`, `0x6b`, `0x73` | the thread's three TLS slots (GDT entries 12, 13, 14) |
| `(n << 3) \| 7` | LDT entry `n`, 0 <= n < 512                              |

These are Linux's values (`__USER32_CS`, `__USER_DS`, `__USER_CS`,
`GDT_ENTRY_TLS_MIN` = 12). A program starts on `0x33` / `0x2b` with DS, ES,
FS and GS null.

* **Far transfers.** `ljmp` / `lcall` / `retf` / `iret` between `0x33` and
  `0x23` work as on Linux. Code on `0x23` must lie below 4 GiB: the kernel
  never resumes a `0x23` context whose EIP exceeds `0xFFFF_FFFF`.
* **Data selectors.** DS, ES, FS and GS may hold `0x2b`, a TLS slot or an LDT
  entry. A selector that does not name a present DPL-3 data segment (or
  readable code) at the moment the kernel returns to the thread is entered
  null. SS must name a present, writable, 32-bit DPL-3 data segment; a
  context with any other SS is never resumed (see 1.6).
* **FS / GS bases.** A non-null FS or GS selector carries its base from its
  descriptor (32 bits). `arch_prctl(ARCH_SET_FS / ARCH_SET_GS)` sets a 64-bit
  base and makes the selector null, as on Linux. `FSGSBASE` instructions are
  not available (`#UD`), as with CR4.FSGSBASE clear.
* SGDT / SIDT / SLDT / SMSW / STR raise `#GP` (UMIP; SIGSEGV).

### 1.2 Descriptors: 32-bit data only

TLS slots and LDT entries are given as Linux's 16-byte `struct user_desc`:

```
u32 entry_number; u32 base_addr; u32 limit;
u32 flags: bit 0 seg_32bit, bits 1-2 contents, bit 3 read_exec_only,
           bit 4 limit_in_pages, bit 5 seg_not_present, bit 6 useable, bit 7 lm
```

A descriptor is accepted when it is **empty** (Linux's `LDT_empty`: base,
limit and every flag but `read_exec_only` and `seg_not_present` zero, those
two set; or all 16 bytes zero, which clears the slot) or a **32-bit data
segment**: `seg_32bit` = 1 and `contents` 0 (expand-up) or 1 (expand-down).
`read_exec_only` makes it read-only; `limit_in_pages` sets 4 KiB granularity;
`useable` sets the AVL bit (not for `modify_ldt` function 1).

**Deviation:** code segments (`contents` 2 or 3) and 16-bit segments
(`seg_32bit` = 0) are refused with `EINVAL`. Wine's WoW64 needs neither (it
runs 32-bit code on `0x23`). As a result no 16-bit stack segment can exist,
so the kernel never needs Linux's espfix.

### 1.3 System calls

* **`set_thread_area(struct user_desc *u)`**: x86-64 number 205, i386
  number 243.
  * `entry_number` = -1 picks the first free slot of 12..=14. Linux writes
    that slot back into `u->entry_number` before it installs the descriptor:
    `EFAULT` if it cannot, `ESRCH` if no slot is free.
  * Any other entry outside 12..=14 is `EINVAL`, and so is a refused
    descriptor.
  * Slots are per thread. `clone` and `fork` copy them; `execve` clears them.
* **`get_thread_area(struct user_desc *u)`**: 211 / 244. It reads
  `u->entry_number` (12..=14, else `EINVAL`) and writes the slot back in
  Linux's `fill_user_desc` form.
* **`modify_ldt(int func, void *ptr, unsigned long bytecount)`**: 154 / 123.
  The LDT is per process (per address space): `fork` copies it and `execve`
  starts without one.
  * `func` 0 reads the raw 8-byte descriptors, at most 512 entries (4096
    bytes). With no LDT the result is 0; otherwise it is the byte count,
    clamped to 4096. Bytes past the table up to that count are zero.
  * `func` 2 is `read_default_ldt`: 128 zero bytes at most.
  * `func` 1 (old mode: base 0 + limit 0 clears, no AVL) and `0x11` write
    one entry. `bytecount` must be exactly 16 and `entry_number` below 512,
    else `EINVAL`.
  * Any other `func` is `ENOSYS`.
  * The result is returned as Linux returns it, an `unsigned int`: a 64-bit
    caller sees an error as `0x0000_0000_FFFF_FFxx`, not sign-extended.
  * **Deviation:** other threads of the process see a change at their next
    kernel entry (any system call, interrupt or preemption), not through an
    immediate IPI. A thread that only spins in Ring 3 sees it within one
    timer tick.

### 1.4 `int $0x80`

Vector `0x80` is a DPL-3 gate. From 64-bit or 32-bit code it is the i386
system call:

* The number is in EAX; the arguments are in EBX, ECX, EDX, ESI, EDI and EBP,
  32 bits each (a 64-bit pointer argument loses its high half).
* The result is in RAX. Registers other than RAX are preserved.

Served i386 numbers, each mapped to its x86-64 call:

| i386 | call            | i386 | call             |
|------|-----------------|------|------------------|
| 1    | exit            | 158  | sched_yield      |
| 3    | read            | 224  | gettid           |
| 4    | write           | 243  | set_thread_area  |
| 20   | getpid          | 244  | get_thread_area  |
| 123  | modify_ldt      | 252  | exit_group       |

Every other i386 number returns `-ENOSYS`.

**Deviation:** there is no i386 personality. Pure WoW64 makes its 32-bit
code's system calls through the 64-bit side, so it needs nothing more.

Other behaviour:

* A call interrupted under `SA_RESTART` is restarted with its i386 number.
* Syscall User Dispatch sees `int $0x80` calls with their raw number, as on
  Linux.

### 1.5 Other entry instructions

* **`SYSCALL` from 32-bit code** never runs a system call. It is delivered
  as `SIGILL` (`ILL_ILLOPN`, `REG_TRAPNO` 6) with RIP on the instruction.
  This matches what Intel CPUs raise, so a program cannot depend on it
  either way.
* **`SYSENTER`** raises `#GP` (`SIGSEGV`) or `#UD` (`SIGILL`), depending on
  the CPU: `SYSENTER_CS` is 0.

### 1.6 Signals

* The `rt_sigframe` is Linux's x86-64 frame, built on the stack the thread
  was on (its 32-bit stack, unless `SA_ONSTACK`).
* `uc_mcontext.gregs[REG_CSGSFS]` holds CS in bits 0..15 and SS in bits
  48..63. GS and FS are written 0, as Linux's `setup_sigcontext` does.
* The handler runs on `0x33` / `0x2b`. DS, ES, FS and GS keep the values the
  interrupted code had.
  * A 64-bit handler entered from 32-bit code therefore still has the 32-bit
    FS: it must not touch thread-local storage before it restores its own
    base, exactly as on Linux (Wine re-sets it with `arch_prctl`).
* `rt_sigreturn` restores CS and SS from `REG_CSGSFS` with RPL 3 forced, as
  Linux does, so a handler can return into 32-bit code.
  * A frame whose CS is neither `0x23` nor `0x33`, or whose SS is not a
    writable 32-bit data segment, ends the process with `SIGSEGV`; so does
    `0x23` with RIP above 4 GiB. The kernel never runs the forged context.

### 1.7 Checkpoints

**Deviation:** `ophanim-snap` context images carry no selectors, TLS slots
or LDT. A process with any of them is refused with `EOPNOTSUPP`. That means
a thread that is in or was last in 32-bit code, holds a TLS slot, has
non-null data selectors or made an `int $0x80` call, or a process whose LDT
is not empty. It is refused rather than restored wrong.
