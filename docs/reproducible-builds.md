# Reproducible builds and the published PCR 8 value

A release of Aetherion is reproducible: anyone with the same commit, the same pinned toolchain
(`rust-toolchain.toml`) and the same Limine binaries gets a byte-identical kernel ELF, ISO and USB
image. They also get the same **PCR 8** value, the kernel-image measurement that the kernel extends
at boot and that every attestation quote carries. A verifier can therefore compute the expected
PCR 8 from a published release, or from its own rebuild, without booting anything.

## Checking it: `cargo xtask repro`

```
cargo xtask repro          # two release builds, compared; manifest in target/aetherion/repro/MANIFEST
cargo xtask repro --keep   # keep both build trees (for diffing)
```

`repro` copies every tracked file of the checkout, as it is in the working tree, into two fresh
trees at different paths and depths under the temporary directory (`$TMPDIR`, usually `/tmp`;
about 0.5 GiB each):

- `$TMPDIR/aetherion-repro/a/aetherion`
- `$TMPDIR/aetherion-repro/b/second-checkout/src`

The trees must not lie inside another cargo project. Cargo merges the `.cargo/config.toml` of
every parent directory, so a tree inside the checkout (`target/...`) gets the kernel's rustflags
twice. The code is the same, but the ThinLTO symbol hashes differ from a build in the checkout
itself. `repro` refuses a tree under a parent `.cargo` configuration (other than `CARGO_HOME`'s).
With the trees outside, `repro`'s kernel, ISO and USB image are byte-identical to `cargo xtask
iso --release` / `usb-image --release` in the checkout (same commit and `SOURCE_DATE_EPOCH`).

In each tree it runs `cargo xtask iso --release` and `cargo xtask usb-image --release`. Both trees
share the same `AETHERION_COMMIT`, `SOURCE_DATE_EPOCH` and `LIMINE_DIR`. The kernel ELF, the ISO
and the USB image must match byte for byte, and so must the kernel image and the PCR 8 value
derived from each ELF. If anything differs, the command fails, names what differs and keeps both
trees. The manifest goes to `target/aetherion/repro/MANIFEST` in the checkout.

On success it writes `MANIFEST`:

```
version            <workspace version>
commit             <short hash, -dirty with uncommitted changes>
SOURCE_DATE_EPOCH  <seconds>
toolchain          <rust-toolchain.toml channel>
sha256 <hex>  aetherion-kernel
sha256 <hex>  aetherion.iso
sha256 <hex>  aetherion-usb.img
sha256 <hex>  limine/BOOTX64.EFI (input)
sha256 <hex>  limine/limine-uefi-cd.bin (input)
kernel-image-sha256 <hex>  (__text_start..__rodata_end as loaded)
pcr8               <hex>  (software bank, or a TPM PCR 8 nothing extended before Aetherion)
```

Publish the manifest with a release, and build releases from a clean tree: a `-dirty` commit is a
different kernel.

### What `repro` does not cover

- **Other machines.** Both builds run on one machine. Rustup ships the same toolchain binaries
  everywhere, and nothing machine-specific reaches the outputs, so builds on two hosts should
  match. Confirm it by comparing their manifests.
- **Limine.** The bootloader is an input (`cargo xtask fetch-limine`), not something xtask
  builds. The manifest records the SHA-256 of the two Limine files that go into the images.
- **The Linux userland image** (`--rootfs`, PCR 9). User programs are built with crates.io
  dependencies from the local cargo registry and are not yet remapped.

## How the build is made deterministic

| Source of difference | Fix |
|---|---|
| Absolute checkout path in DWARF (`DW_AT_comp_dir`, file names) and, through ThinLTO module hashes, in local symbol names (`.llvm.<hash>`) | Every kernel build xtask runs passes `--remap-path-prefix` for the checkout (`.`), `CARGO_HOME` (`/cargo`) and `RUSTUP_HOME` (`/rustup`). The flags go through `cargo --config 'target.x86_64-unknown-none.rustflags = [...]'`, which adds them to the rustflags in `.cargo/config.toml` instead of replacing them. Cargo keeps rustflags out of `-C metadata`, so symbol hashes do not depend on the path either. |
| ISO timestamps (files, directories, volume descriptors, El Torito catalog, GPT GUIDs) | Every file and directory staged for `xorriso` gets the mtime `SOURCE_DATE_EPOCH`, and `xorriso` gets the variable, which it applies to its volume dates, `--set_all_file_dates set_to_mtime` and the GPT disk GUID (`man xorrisofs`, ENVIRONMENT). Rock Ridge (`-r`) records owner and group 0. |
| `SOURCE_DATE_EPOCH` itself | Taken from the environment if set (reproducible-builds.org), else the commit time of `HEAD`, else 2026-01-01 00:00:00 UTC. |
| USB image (FAT, GPT) | Already deterministic: FAT dates are a fixed 2026-01-01, and the GPT GUIDs are derived from the contents. |
| The kernel's version line | `AETHERION_COMMIT` overrides the commit xtask asks git for, so trees outside the repository print the same one. |

The kernel embeds no build time, host name or absolute path. Panic locations are relative to the
workspace, and `core`'s are `/rustc/<hash>/...`. Before the remapping, two checkouts already
produced the same `.text`, `.rodata` and `.data` (so the same PCR 8), but different ELF files.

A plain `cargo build` does not remap, so its kernel differs from xtask's and so does its PCR 8.
Published values always come from `cargo xtask` (`repro`, or `build --release` / `iso --release`
from the same commit).

## Computing PCR 8 as a verifier

The kernel measures `__text_start..__rodata_end`: its text and read-only data, including the GOT,
as Limine loaded them. The extended value is an IMA-style template:

```
image    = bytes [__text_start, __rodata_end) of the loaded kernel
             (the PT_LOAD file bytes, zero where no segment covers an address)
template = SHA-256( u16le(1 = EventKind::Kernel) ‖ SHA-256(image) ‖ u16le(len(desc)) ‖ desc )
desc     = "aetherion-kernel text+rodata"   (ophanim_attest::pcr::KERNEL_EVENT)
PCR 8    = SHA-256( 0^32 ‖ template )
```

`ophanim_attest::pcr::kernel_pcr(image)` computes this value. Link the crate (`MIT OR
Apache-2.0`, `default-features = false`) instead of reimplementing it. xtask uses the same function
(`xtask/src/repro.rs`), and every `cargo xtask selftest` boot checks the first four bytes of the
PCR 8 the kernel logs (`kernel image N KiB -> PCR 8 xxxxxxxx..`) against the value computed from the
ELF it booted.

The published value is what a **software PCR bank** holds, and what a TPM's PCR 8 holds when
nothing extended it before Aetherion. If firmware or a bootloader extended PCR 8 first, the
measurement log says so: the attestor reads each TPM register at start-up, and its first event for
a register that is not zero is `EventKind::Initial` ("tpm initial value") with that value. A verifier replays the
log (`Quote::check_log`) and checks that the kernel event's digest is `kernel-image-sha256` from the
manifest; it does not compare the raw register value.
