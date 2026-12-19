# Security policy

## Reporting a vulnerability

Please report vulnerabilities **privately**, through **GitHub Private Vulnerability Reporting**
(GitHub Security Advisories). Do not open a public issue, pull request or discussion for them.

Open the repository's **Security** tab and choose **Report a vulnerability**, or go to
`https://github.com/ZeroAetherion/Aetherion/security/advisories/new`. Only you and the maintainers can
see the report, and the fix can be prepared in a private fork linked to the advisory.

Please include the affected commit or tag, the component (crate and file if you know them), the
impact as you understand it, and steps or a proof of concept to reproduce it (a self-test or a
host test is ideal). We will acknowledge your report, keep you informed while we work on a fix,
and credit you in the advisory unless you prefer to stay anonymous. Please give us a reasonable
time to release a fix before disclosing publicly.

### Supported versions

Aetherion is pre-1.0 research software. Fixes go to the `master` branch and the latest release tag
(currently `v4.3.0`). Older tags are not maintained.

## The trusted computing base

Aetherion is a **framekernel**: `seraph-frame` is the only crate permitted to contain `unsafe` code,
and it is the kernel's trusted computing base (TCB). Every other kernel crate is
`#![forbid(unsafe_code)]`, which the build enforces (`cargo xtask check-unsafe`). The frame's
contract is that every API it exports is **safe and sound**: no caller can cause undefined
behaviour, whatever arguments it passes.

So a bug in a safe crate (a driver, the filesystem, the Linux personality) can produce wrong
results or a denial of service, but it should not be able to corrupt memory outside Rust's safety
guarantees. **A way for safe code to cause undefined behaviour through a frame API is a security
vulnerability**, even if no exploit is known. So is any way around the guarantees below.

Also in the TCB: the Rust compiler and `core`/`alloc`, the Limine bootloader, UEFI firmware, CPU
microcode and System Management Mode, and the hardware itself.

## Security guarantees

What the kernel is designed to enforce, verified by host tests and QEMU self-tests:

- **W^X:** no memory is ever writable and executable at once, by construction. This covers kernel
  mappings, user mappings (no RWX `mmap`/`mprotect`, Win32 RWX allocations refused), DRM buffers,
  bypass lanes and guest memory. There is no JIT: Wasm extensions are interpreted.
  **The one exception is opt-in and per process (v4.3.0):** a process holding EXECUTE on
  capability kind 15 (`Object::WxCompat`) may call `prctl(PR_AETHERION_WX, ENABLE)` and then map
  *private* memory writable and executable (Wine's WoW64 thunks). Kernel-started writers hold it;
  a forked child only when its parent passes kind 15 on by name. Shared memory, device memory and
  ELF segments stay never executable, MDWE refuses it, `execve` ends it, and revoking the
  capability stops new opt-ins. Such pages always carry the user bit, so SMEP keeps Ring 0 from
  executing them, and the kernel half still holds no W+X page (checked by the self-tests and
  measured into PCR 10).
- **32-bit user code (v4.3.0):** 32-bit compatibility-mode code runs only on the fixed selectors
  `0x23` / `0x2b`. The per-thread TLS slots and the per-process LDT accept 32-bit data
  descriptors only (no code, conforming or 16-bit segments, so no ESP leak and no espfix), a
  context is entered only if its selectors check and its EIP is below 4 GiB, signal returns force
  RPL 3 and a forged CS ends the process, compat-mode `SYSCALL` (CSTAR) and `SYSENTER` raise
  faults instead of entering the kernel, and UMIP keeps the GDT/IDT addresses hidden.
- **Memory exhaustion (v4.3.0):** user pages never take the kernel's frame reserve (1/32 of RAM,
  8..256 MiB); a process whose fault finds no memory is OOM-killed, not the kernel.
- **Hardware hardening:** NX, SMEP and SMAP when the CPU has them; guard pages under every kernel
  stack; double faults on a separate stack.
- **IOMMU default deny:** every PCIe endpoint starts with bus mastering off, and bus mastering is
  refused unless an enforcing IOMMU (Intel VT-d or AMD-Vi) guards the device. Each driver gives its
  device a fresh domain that maps only the buffers it needs; a page leaves a domain only after the
  IOTLB invalidation completed. Blocked DMA is logged and attributed.
- **Capabilities:** every object (files, rings, devices, VMs, streams, checkpoints, extensions) is
  reached through a generation-tagged capability. Derived capabilities can never gain rights,
  revocation cascades to every descendant, and the services sweep the objects behind revoked
  capabilities. Decisions and refusals are recorded in each agent's hash-chained audit log.
- **Isolation of untrusted code:** Ring-3 programs, Wasm extensions (fuel-metered, verified before
  running, host calls re-authorized on every call), hypervisor guests (every exit decoded and
  checked; passthrough devices confined to the guest's RAM) and network peers are all treated as
  hostile.
- **Integrity and post-quantum crypto:** AetherionFS verifies every block against its Merkle
  digest; KV cache pages, checkpoints and HID input batches are sealed with keyed BLAKE3 or signed
  with ML-DSA-65 and verified before use. Quotes are signed with ML-DSA-65 (FIPS 204); network
  sessions use ML-KEM-768 (FIPS 203). All of the crypto is in-tree (`cherub-crypto`), with no
  external crates.
- **Encryption at rest for `/data`:** an encrypted `SOVDATA` volume (AetherionFS format 3) stores
  only ciphertext: every block is ChaCha20-encrypted under a synthetic nonce and authenticated with
  a keyed BLAKE3 MAC (bound to its address, length and tree level) that is checked before
  decryption, and the superblocks are MAC'd too. The random volume key is wrapped under an
  Argon2id key from the passphrase. Unlocking (`/dev/aetherion-data`) is open only to
  kernel-started processes, backs off exponentially after a wrong passphrase, and is audited; the
  kernel wipes the passphrase and key material when it drops them.
- **Sealed enclaves:** a sealed Ring-3 address space cannot be read, written, traced or inspected by
  any other process, and attempts are audited.

## Known limits

Please read these before relying on Aetherion for anything that matters:

- **Not audited.** Neither the kernel nor the in-tree cryptography has had an independent security
  audit. The crypto is tested against OpenSSL 3.5 interoperability vectors, which shows
  correctness, not resistance to side channels.
- **Mostly emulation.** Every feature is verified under QEMU; real hardware so far is one AMD
  desktop (Ryzen 7 9800X3D) booting from USB.
- **Interrupt remapping on AMD-Vi only:** on Intel VT-d, MSIs still pass through the IOMMU
  untranslated, so a malicious device can raise interrupts it was not given (DMA itself is still
  confined).
- **`/data` encryption covers `/data` only.** The root volume is not encrypted, and while `/data` is
  unlocked its keys live in kernel memory. The passphrase is the only secret: a weak one falls to
  an offline guessing attack on a stolen stick, however costly Argon2id makes each guess.
- **No TPM in testing:** without a TPM, attestation uses a software PCR bank and a per-boot machine
  key, so quotes prove nothing about the platform to a remote verifier. Hardware enclave backing
  (SEV-SNP, TDX) is detected but not used.
- **Network sessions without a pre-shared key** are encrypted but not authenticated: an active
  man-in-the-middle can intercept them.
- **Intel VT-x is not used:** guests on Intel hosts run on the emulated vCPU.
- Micro-architectural side channels (Spectre-class attacks) are not specifically mitigated.

Reports about these limits are still welcome, especially if one turns out to be worse than
described here.
