# `/dev/aetherion-data` — Ring-3 ABI

Status: new in Aetherion v4.2.0. This document is the whole interface. You can
write a client, or a tool that builds or checks an encrypted volume, from it
alone, without reading or linking any Aetherion crate.

`/dev/aetherion-data` unlocks the **encrypted `/data` volume**. That is the
AetherionFS volume on the boot stick's `SOVDATA` partition. When its format is
version 3, encryption at rest is on. A Ring-3 program writes a passphrase to
the device. The kernel derives the volume key from the passphrase with
Argon2id and mounts the volume. From then on every process sees `/data`.

## 1. The locked volume

The kernel looks for the `SOVDATA` partition (the Aetherion data type
`41455448-4441-5441-A000-534F56444154`, on the uniquely identified boot disk).
If either superblock slot of the volume on it is format version 3 with a lock
header (section 5), the volume is **locked**:

* The `/data` capability (kind 14, `DataVolume`) exists. `PR_AETHERION_CAPS`
  `LIST` shows it, with its rights.
* `/data` does not exist yet:
  * paths under it answer `ENOENT` (creating something there answers `EROFS`);
  * `ls /` does not list `data`;
  * `/proc/mounts` does not list it.
* The boot log says
  `data  SOVDATA partition #N (size) holds an encrypted AetherionFS volume
  (Argon2id M MiB, t = T, p = P): locked until /dev/aetherion-data unlocks it`.
  The inventory's `root` line says `/data SOVDATA #N size (encrypted, locked)`.

The kernel never formats or rewrites the volume to unlock it. Unlocking only
reads.

## 2. Opening

`open("/dev/aetherion-data", O_RDWR)` (character device, misc major 10, minor
245).

* It needs **EXECUTE** on the caller's kind-14 capability, otherwise `EACCES`.
* Only processes **the kernel starts** hold that right. A process that writes
  the volume gets READ | WRITE | EXECUTE; a reader gets READ only.
* A forked child's kind-14 capability never carries EXECUTE, whatever its
  parent's child scope says. So a child (and anything it `execve`s) cannot
  unlock the volume.
  * Side effect: a forked child cannot take directory snapshots on `/data`
    either, because those need EXECUTE too.
* A narrowed process holds a directory scope instead of the whole-volume
  capability (`PR_AETHERION_CAPS` `RESTRICT_DIRS`, or Landlock). It is refused.
* With no `SOVDATA` volume served at all, the answer is `ENODEV`.

The open file is not checkpointable.

## 3. `read`: the status

A `read` of at least 16 bytes returns this status, little-endian. The file
offset is ignored, so every read returns the current status.

| Offset | Size | Field |
|---|---|---|
| 0 | `u32` | state: 0 none, 1 **locked**, 2 **unlocked**, 3 plain (an unencrypted volume, mounted) |
| 4 | `u32` | wrong passphrases since the last unlock (reset by a successful unlock and by a reboot) |
| 8 | `u64` | milliseconds before the next unlock attempt is taken (0: now) |

A shorter buffer is `EINVAL`.

## 4. `write`: commands

Each `write` is exactly one command. A command split over several writes, or
a write that carries more than one command, is `EINVAL`.

| Offset | Size | Field |
|---|---|---|
| 0 | `u32` | command: **1 = UNLOCK** (no other command exists) |
| 4 | `u32` | n: the passphrase's length, 1..=1024 |
| 8 | n bytes | the passphrase (any bytes; no terminator; it is not normalised) |

The total length must be exactly 8 + n. Anything else is `EINVAL`.

`UNLOCK` checks the capability again (`EACCES`). The kernel then:

1. reads the lock headers;
2. derives the key-encryption key with Argon2id under the header's cost;
3. checks the header's MAC;
4. unwraps the volume key;
5. mounts the volume with it.

The call blocks while this runs, which is about a second at the default cost.
The personality lock is not held meanwhile, so other processes keep running.
Only one attempt runs at a time.

| Result | Meaning |
|---|---|
| 8 + n | Unlocked: `/data` is mounted for every process now. |
| `EKEYREJECTED` | Not the volume's passphrase. The failure count goes up, and the next attempt must wait 1 s, then 2 s, 4 s, ... (doubling, at most 256 s). |
| `EAGAIN` | That wait has not passed yet (see the status's third field). Nothing was tried. |
| `EALREADY` | Already unlocked. |
| `ENODEV` | No encrypted volume is served (none at all, or a plain one). |
| `EINVAL` | Malformed command, or a lock header that asks for more than the kernel allows: m > 262144 KiB, t > 10 or p > 8. |
| `ENOMEM` | The kernel could not get the Argon2id memory. |
| `EIO` | The key unwrapped, but the volume did not mount: a damaged or tampered superblock in both slots. |

Every attempt is audited, both in the caller's hash-chained audit log and in
the Linux personality's (which outlives processes):

* `DataUnlocked`: a = volume id, b = pid.
* `DataUnlockDenied`: a = volume id, b = errno | pid << 16.

The personality's copies of the passphrase (the gathered write buffer and the
job request) are wiped once they are no longer needed. So are the kernel's key
material and the Argon2id memory.

A program never needs to "lock" the volume again. It stays mounted until the
machine resets or powers off, and power transitions commit it first.

## 5. On-disk format (AetherionFS version 3)

These are the parts a host tool needs to make or check an encrypted volume.
`cargo xtask usb-image --data --passphrase-file F [--data-argon2 M_KIB,T]` is
one such tool.

### Keys

* **VK, the volume key.** 32 random bytes, chosen when the volume is made. It
  never changes.
* **Subkeys.** Each is the BLAKE3 `derive_key` of VK under its own context
  string:

  | Subkey | Context string |
  |---|---|
  | block cipher | `aetherion-fs 2026-12 block cipher key` |
  | block MAC | `aetherion-fs 2026-12 block mac key` |
  | synthetic tag | `aetherion-fs 2026-12 synthetic tag key` |
  | superblock MAC | `aetherion-fs 2026-12 superblock mac key` |
  | extended-attribute MAC | `aetherion-fs 2026-12 xattr mac key` |

  The xattr key is the volume's own, so attributes verify on any machine.

### Lock header

The lock header is stored in clear in **every** superblock of the volume, at
byte 200 of the 4096-byte superblock (its layout is under "Superblock"
below). Its fields:

| Offset in the header | Size | Field |
|---|---|---|
| 0 | 4 | magic `PLK1` |
| 4 | `u32` | Argon2id memory m, in KiB |
| 8 | `u32` | Argon2id passes t |
| 12 | `u32` | Argon2id lanes p |
| 16 | 16 | salt (random) |
| 32 | 32 | wrapped VK |
| 64 | 32 | MAC |

To unwrap VK from the header:

1. **KEK.** KEK = Argon2id version 0x13 (RFC 9106) with:
   * password = the passphrase;
   * salt = the header's salt;
   * no secret;
   * associated data = `aetherion-fs 2026-12 data volume`;
   * cost m, t, p from the header;
   * a 32-byte tag.
2. **Wrap keys.** Two BLAKE3 `derive_key`s of KEK:
   * the wrap cipher key, under `aetherion-fs 2026-12 wrap cipher key`;
   * the wrap MAC key, under `aetherion-fs 2026-12 wrap mac key`.
3. **Wrapped VK.** The header stores VK XOR the ChaCha20 (RFC 8439)
   keystream of the wrap cipher key, with nonce 0 and counter 0.
4. **MAC.** The header's MAC is the keyed BLAKE3, under the wrap MAC key, of
   `PLK1` || m || t || p (each `u32` LE) || salt || the volume UUID || the
   wrapped VK. A wrong passphrase fails here. Compare in constant time.

### Superblock

A version-3 superblock is laid out like version 2, with these differences:

| Offset | Content |
|---|---|
| 8 | version = 3 |
| 48, 112 | the two root pointers, 64 bytes each (see "Blocks") |
| 176 | UUID |
| 192 | features, including `ENCRYPTED` (4) |
| 200 | the lock header |
| 4064 | instead of the plain checksum: the keyed BLAKE3 of bytes 0..4064 under the superblock MAC key |

A version-2 or version-1 superblock never carries `ENCRYPTED`. An unlocked
mount ignores slots that are not version 3, so writing a plain superblock
over a slot cannot downgrade the volume.

### Blocks

Every node and file extent is encrypted on its own, as follows:

* **Tag.** T = the first 16 bytes of the keyed BLAKE3 (synthetic-tag key) of
  the plaintext.
* **Ciphertext.** The plaintext XOR the ChaCha20 keystream under the block
  cipher key, with nonce = T[0..12] and counter 0 at the block's first byte.
* **MAC.** The keyed BLAKE3 (block MAC key) of block number (`u64` LE) ||
  length (`u32` LE) || level (`u8`) || T || ciphertext.

The pointer to the block stores the block number, length, level, the MAC (in
the 32-byte digest field) and T. That makes pointers 64 bytes instead of 48,
so an internal node holds at most 50 children.

To read a block:

1. check the MAC *before* decrypting;
2. decrypt;
3. recompute T and compare it.

Either check failing makes the read fail as corrupt. Parents hold their
children's pointers, and the MAC'd superblock holds the roots. The tree is
therefore a Merkle tree over ciphertexts.

Equal plaintexts within one volume give equal tags, so they deduplicate. That
is why the tag is keyed by the volume: the same block on two volumes has
different ciphertexts.

### Not covered

* Rolling the whole volume back to an older copy of itself. There is no
  counter outside the volume to detect that.
* Someone who replaces the code that unlocks the volume.
