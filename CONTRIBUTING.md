# Contributing to Aetherion

Thanks for your interest! Bug reports, documentation fixes, tests, drivers and design
discussions are all welcome, whatever your experience with kernels. If you are unsure whether
something is wanted, open an issue first and ask; we would rather talk early than have you
spend time on a change we can't take.

## Before you start

- Read [README.md](README.md) for the build setup and [ARCHITECTURE.md](ARCHITECTURE.md) for the
  map of the kernel.
- [`CLAUDE.md`](CLAUDE.md) is the complete rulebook. It is long; you don't need to memorize it,
  but check the section for the area you're changing. Pull requests are reviewed against it.
- Security issues: please **don't** open a public issue. See [SECURITY.md](SECURITY.md).

## The two rules that matter most

### 1. `unsafe` lives only in `seraph-frame`

Aetherion is a framekernel: `seraph-frame` is the only crate allowed to contain `unsafe` code
(raw pointers, inline assembly, port I/O, MSRs, `UnsafeCell` + `unsafe impl Sync`, and so on).
Every other crate starts with `#![forbid(unsafe_code)]` and has `[lints] workspace = true` in its
`Cargo.toml`.

- If a safe crate seems to need `unsafe`, first try to express it safely. If it truly needs a new
  hardware primitive, propose a **small, sound** API for the frame: no caller may be able to cause
  undefined behaviour, whatever arguments it passes. Validate, bounds-check, copy out. Mechanism
  goes in the frame; policy stays in the safe crates.
- Never add `#[allow(unsafe_code)]`, `asm!` outside the frame, or a frame API that maps an
  arbitrary physical address, edits a page-table entry or sets a user RIP.
- In the frame, every `unsafe` block needs a `// SAFETY:` comment and every `unsafe fn` a
  `# Safety` section.
- `cargo xtask check-unsafe` enforces this, and runs on every `build`, `iso` and `run`.

User programs under `user/` are safe Rust too. The one documented exception is
`user/nt-test/src/sys.rs`; please don't add others.

### 2. No external crates in the kernel workspace

The kernel workspace has **zero crates.io dependencies**: drivers, the filesystem, crypto and the
Wasm interpreter are all in-tree. A new dependency needs a strong justification, must be `no_std`
and audited, and must not bring `unsafe` into a non-frame crate's own source. Never add a crates.io
crypto crate. (Programs under `user/` may use ecosystem crates; they are not part of the kernel.)

## Writing code

- **Put hardware-independent logic in host-testable crates** (`#![cfg_attr(not(test), no_std)]`)
  and add host tests; register new crates with `cargo xtask test`. Drivers are tested against
  simulated devices.
- **Follow the lock order** in [ARCHITECTURE.md](ARCHITECTURE.md#lock-ordering-summary): never take
  a sleeping mutex under a spinlock, never hold two sleeping mutexes (except `KV` before `GPU` or
  `STORAGE`), and never allocate or drop shared memory under the frame's `VM` lock.
- **Gate and audit:** every new intent or device operation checks a capability and audits its
  outcome in the caller's log.
- **New hardware features** need a self-test (`cargo xtask selftest`) that runs under QEMU,
  ideally under both Intel VT-d and AMD-Vi, and proves zero leaks across repeated runs.
- **Boot messages stay phase-neutral:** never put a phase or version number in a boot message
  or a self-test expectation.
- **Kernel code uses no SSE/AVX** (soft-float target).

## Before opening a pull request

Run the full checklist. All of it must pass:

```sh
cargo xtask check-unsafe                  # framekernel guardrails
cargo fmt --all --check                   # formatting
cargo clippy --workspace --exclude xtask  # no warnings
cargo clippy -p aetherion-kernel --features "<every selftest-* feature, comma-separated>"
cargo clippy -p xtask --target x86_64-unknown-linux-gnu
cargo clippy --target x86_64-unknown-linux-gnu -p <each host crate you touched> --tests
cargo xtask test                          # host unit tests
cargo xtask selftest                      # every QEMU boot self-test
cargo xtask run --headless                # must reach "Boot complete" without a panic
```

The self-test suite takes a while under TCG; for a quick loop, run just the cases for your area
(`cargo xtask selftest --list`) and the full suite before you push.

In the pull request, describe **what** changed and **why**, which invariants it touches, and how
you tested it. Keep unrelated changes in separate pull requests; toolchain bumps get their own.

## Signing off your commits (DCO)

Aetherion uses the [Developer Certificate of Origin 1.1](DCO) instead of a contributor license
agreement. By adding a `Signed-off-by` line to each commit, you certify that you wrote the change
or otherwise have the right to submit it under the project's licenses. Git adds it for you:

```sh
git commit -s -m "cherub-fs: add a test for snapshot rollback"
```

This appends `Signed-off-by: Your Name <you@example.com>` using your `user.name` and
`user.email`. Use your real name (or the name you are known by in the community). Forgot it? Run
`git commit --amend -s` for the last commit, or `git rebase --signoff master` for a branch.

## Licensing of contributions

Contributions are accepted under the license of the files they touch:

- kernel crates (`crates/`, `xtask/`): **GPL-2.0-only** with the Syscall, User-Space & Firmware
  Boundary Exception;
- `crates/cherub-crypto`, `crates/ophanim-attest`, and user-space programs and SDK material
  (`user/`): **MIT OR Apache-2.0**.

See [LICENSING.md](LICENSING.md) for what that means.
