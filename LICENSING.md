# Licensing

> **Copyright (C) 2026 Bobby "Zero" Spicer and The Aetherion Project Developers.**
>
> The Aetherion kernel is licensed under the GNU General Public License, **version 2 only**
> (`GPL-2.0-only`, not "any later version"), **plus the
> [Syscall, User-Space & Firmware Boundary Exception](#the-syscall-user-space--firmware-boundary-exception)**
> below, an additional permission from the copyright holders. [`LICENSE`](LICENSE) holds the
> verbatim GPL-2.0 text only; this file holds the exception, which applies to the kernel together
> with it. `cherub-crypto`, `ophanim-attest` and everything under `user/` are `MIT OR
> Apache-2.0` instead.

Aetherion uses two licenses, split at the same boundary that the kernel enforces in hardware:
everything that runs **inside** the kernel is copyleft, everything **outside** it is yours. Two
library crates that both sides need (the cryptography and the attestation verifier) are
permissive, so applications can link them too.

| What | Where | License |
|------|-------|---------|
| The Aetherion kernel: every workspace crate except the two below, and the build tool | `crates/aetherion-kernel` and the Nine-Choir crates `crates/seraph-*`, `cherub-*`, `ophanim-*`, `dominion-*`, `virtue-*`, `power-*`; `xtask/` | `GPL-2.0-only` + the [Syscall, User-Space & Firmware Boundary Exception](#the-syscall-user-space--firmware-boundary-exception) |
| Shared libraries: cryptography and attestation | `crates/cherub-crypto`, `crates/ophanim-attest` | `MIT OR Apache-2.0`, at your option |
| User-space programs, SDKs, headers and starter templates | `user/` (and future SDK crates outside the kernel) | `MIT OR Apache-2.0`, at your option |
| Third-party material | see [below](#third-party-material) | its own license |

The full texts are in [`LICENSE`](LICENSE) (the verbatim GPL-2.0, which GitHub shows as the
repository's license) and in `LICENSE-MIT` / `LICENSE-APACHE`
next to the permissive code ([`user/`](user/LICENSE-MIT),
[`crates/cherub-crypto/`](crates/cherub-crypto/LICENSE-MIT),
[`crates/ophanim-attest/`](crates/ophanim-attest/LICENSE-MIT)). Contributions are accepted under the
[Developer Certificate of Origin 1.1](DCO) (see [CONTRIBUTING.md](CONTRIBUTING.md)).

> This page is a plain-language summary followed by the exception's legal text. It is not legal
> advice. Where the summary and the legal texts differ, the legal texts govern.

## In plain language

**If you write software that runs on Aetherion,** you can license it however you want, including
as closed source. Games, anti-cheat clients, launchers, proprietary user-space drivers and tools
that use Aetherion through its system calls, `/dev` nodes, `dominion-ring` bypass lanes or
`dominion-bus` intents are *using* the kernel, not deriving from it. The GPL does not reach them.

**If you ship devices or products built on Aetherion,** you can sell them, build a commercial
ecosystem on top of them and bundle closed-source device firmware (for example a GPU's GSP
firmware or a NIC's controller firmware) with them. The one obligation: if you distribute a
**modified Aetherion kernel**, its source code goes along with it under `GPL-2.0-only`, as the GPL
requires. Improvements to the kernel stay open for everyone; your products and applications stay
yours.

**If you build against the user-space SDK and templates in `user/`,** they are `MIT OR
Apache-2.0`: copy them, link them, ship them, with no copyleft obligations.

**If you verify Aetherion quotes or signed input in your own software** (an anti-cheat server or
client, a launcher, a game), link `ophanim-attest` and `cherub-crypto` directly: both are `MIT
OR Apache-2.0`. Build `ophanim-attest` with `default-features = false`. Its default `service`
feature is the kernel's `attest.*` intent service, which pulls in the `GPL-2.0-only` crates
`ophanim-agent`, `dominion-bus` and `cherub-cap`; without it, the crate links only permissive code.
The kernel links both crates too, which is fine: permissive code combines cleanly with
`GPL-2.0-only`.

**If you write Wasm extensions or soft-start shims,** they are yours to license as well, as long
as they talk to the kernel only through its sandboxed host-call ABI (see 2(f) below). The
kernel-side runtimes that load and run them (`power-ext`, `virtue-adapt`) stay `GPL-2.0-only`.

**If you change the kernel itself,** your changes are under `GPL-2.0-only` with the same
exception, like the rest of the kernel. That includes any new code compiled or linked into the
kernel image. Changes to `cherub-crypto` and `ophanim-attest` stay `MIT OR Apache-2.0`, like
those crates.

Only version 2 of the GPL applies, not "any later version".

## The Syscall, User-Space & Firmware Boundary Exception

*Version 1.0. Modeled on the Linux kernel's `Linux-syscall-note`.*

As an additional permission on top of the GNU General Public License,
version 2 (the "GPL"), the copyright holders of the Aetherion kernel grant you the following.

**1. Normal use through the Boundary Interfaces.** A program, library, driver or firmware image
(a "Boundary User") that interacts with the Aetherion kernel only through one or more Boundary
Interfaces is considered normal use of the kernel and is not a "work based on the Program" or a
derived work of the Aetherion kernel under the GPL, whatever its license. This holds even if it
relies on the data formats, constants, structure layouts, schemas or protocol descriptions those
interfaces define, and even if it is distributed together with the kernel.

**2. Boundary Interfaces** are:

- (a) **System calls**: the kernel's system-call and exception entry points as reached from
  Ring 3, including the Linux-personality ABI and the native Win32 entry points
  (`WIN32_IMPORT` / `WIN32_CALL`);
- (b) **Device and file interfaces** exposed to user space, including `/dev/*` nodes (for example
  `/dev/dri/*`, `/dev/ntsync`, `/dev/nvme-lane`, `/dev/aetherion-attest`), `/proc` and `/sys`, and
  files on AetherionFS volumes;
- (c) **IPC interfaces**: `dominion-ring` shared-memory rings and bypass lanes and the `dominion-bus`
  typed intents, schemas and wire formats, when used by code that is not compiled or linked into
  the kernel image;
- (d) **Device firmware interfaces**: the registers, mailboxes, queues, DMA protocols and firmware
  loading mechanisms through which the kernel communicates with firmware running on a device's
  own processor (for example GPU GSP firmware, NVMe, NIC or TPM firmware);
- (e) any other interface that this file, in a future version published by the project,
  explicitly names as a stable boundary;
- (f) **The Wasm host-call ABI**: the documented, capability-gated interface between sandboxed
  WebAssembly modules and the kernel's Wasm runtimes. That is the module format the runtimes
  verify and accept, loading through the `ext.load` and `adapt.install_shim` intents, the
  `aetherion` host-function imports (`log`, `now_ns`, `emit`, `random`, each authorized per call by
  an `ExtHost` capability), the exported entry points (`filter`, `observe`, and a shim's `shim`
  export), the event and argument layouts passed to them, and their results.

**3. Firmware.** Closed-source firmware that runs on a device's own processor, and that the
kernel only loads onto the device or communicates with through interfaces under 2(d), is a
separate work. Shipping it on the same medium, image or device as the Aetherion kernel is aggregation
and does not place it under the GPL, provided the firmware is not compiled or linked into the
kernel image.

**4. Wasm extensions and shims.** A WebAssembly module (a `power-ext` extension, a
`virtue-adapt` soft-start shim, or a shim inside an exported bundle) that interacts with the
kernel solely through the Wasm host-call ABI under 2(f), without linking against, embedding or
modifying kernel code, is a Boundary User under section 1, even though the kernel interprets it
in Ring 0. The runtimes themselves (`power-ext`, `virtue-adapt` and the kernel code that hosts
them) are part of the kernel and remain under the GPL.

**5. What this exception does not cover.** It does not cover the Aetherion kernel itself or
modifications to it, and it does not cover code that is compiled, linked or otherwise combined
into the kernel image (including any `GPL-2.0-only` crate in the kernel's build graph). Such code
remains subject to the GPL. (Wasm modules loaded at run time under section 4 are not combined
into the kernel image. Crates that the project licenses permissively, such as `cherub-crypto`
and `ophanim-attest`, keep their own license wherever they are linked.)

**6. Forks.** If you modify the Aetherion kernel, you may extend this exception to your version,
but you are not obliged to. If you do not wish to, delete this exception from your version.

**7. No other change.** This exception grants permissions only. It does not restrict any right you
have under the GPL, and the GPL's terms are otherwise unchanged.

Cargo manifests declare `license = "GPL-2.0-only"`: SPDX has no identifier for this exception, so
the manifests name the base license and this file supplies the additional permission.

## Third-party material

| Material | Where | License | Notes |
|----------|-------|---------|-------|
| Terminus Font (8x16 console glyphs, Lat15-Terminus16) | `crates/seraph-hal/src/font.rs` (generated) | SIL Open Font License 1.1, Reserved Font Name "Terminus Font" | Copyright (c) 2010 Dimitar Toshkov Zhekov. The full license is kept in [`crates/seraph-hal/FONT-LICENSE`](crates/seraph-hal/FONT-LICENSE) and must stay with the font data. |
| Limine bootloader (binary release `v8.x-binary`) | not vendored: `cargo xtask fetch-limine` clones it into `limine/`, and its EFI binaries are copied into the ISO | BSD-2-Clause (see `limine/LICENSE` after fetching) | Keep Limine's license with any ISO you distribute. |
| OVMF (UEFI firmware for QEMU) | provided by the host system, never distributed | BSD-2-Clause-Patent | Used only to boot QEMU. |
| `drm` crate (Smithay) | dependency of `user/linux-test` only, fetched from crates.io | MIT | Not part of the kernel workspace, which has no external dependencies. With it and the permissive `ophanim-attest` (no `service`) + `cherub-crypto`, a distributed `lxtest` binary contains no `GPL-2.0-only` code. |
| Cryptographic test vectors | `crates/cherub-crypto/testdata/` | generated with OpenSSL 3.5 for interoperability tests | Test data only. |

## Contributing

Every contribution is made under the license of the files it touches: `GPL-2.0-only` with the
exception above for the kernel, `MIT OR Apache-2.0` for `cherub-crypto`, `ophanim-attest` and
`user/`. Signing off your commits
(`git commit -s`) certifies the [DCO](DCO). See [CONTRIBUTING.md](CONTRIBUTING.md).
