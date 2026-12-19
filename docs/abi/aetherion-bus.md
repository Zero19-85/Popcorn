# `/dev/aetherion-bus`, `PR_AETHERION_CAPS` and directory snapshots — Ring-3 ABI

Status: stable from Aetherion v3.2.0. This document is the whole interface: a
client can be written from it alone, without reading or linking any Aetherion
crate.

Three interfaces give a Linux process of the Aetherion personality access to
the kernel's own authority model:

* **`/dev/aetherion-bus`** (section 3): call typed *intents* by name (the
  kernel's, or ones another process serves), and register and serve intents
  of one's own in the `app` namespace.
* **`prctl(PR_AETHERION_CAPS)`** (section 4): list the capabilities the
  process holds, drop rights from one of them for good, and choose what the
  processes it forks may hold.
* **Directory snapshots** (section 5): `ioctl`s of type `'P'` on a directory
  descriptor of the AetherionFS volume: snapshot that directory, roll it back,
  list and drop its snapshots.

Every refusal and every use is decided by capabilities the kernel holds for
the process; nothing in user memory is trusted.

## 1. Conventions

* All integers are **little-endian**. Offsets and sizes are in bytes.
  `u8`/`u16`/`u32`/`u64`/`i64` are unsigned/signed fixed-width integers.
* Fields marked *zero* must be zero on input (otherwise `EINVAL`) and are zero
  on output.
* **pad8(n)** is `n` rounded up to a multiple of 8. "*x*, padded" means the
  bytes of *x* followed by zero bytes up to pad8(length). Padding must be
  zero on input.
* Ioctl numbers use the Linux generic encoding
  `dir << 30 | size << 16 | type << 8 | nr`, with `dir` 1 = write
  (user → kernel), 2 = read (kernel → user), 3 = both.
* A failing system call returns `-1` with `errno` set (raw syscall:
  `-errno`). Results carried *inside* records (section 3) are negative errno
  values.
* **Rights** are bit masks: READ = 1, WRITE = 2, EXECUTE = 4. No other bit
  is ever reported or accepted.

errno values used here (x86-64 Linux numbering):

| name           | value | name          | value |
|----------------|-------|---------------|-------|
| `EPERM`        | 1     | `EINVAL`      | 22    |
| `ENOENT`       | 2     | `ENOTTY`      | 25    |
| `ESRCH`        | 3     | `ENOSPC`      | 28    |
| `EIO`          | 5     | `EROFS`       | 30    |
| `EBADF`        | 9     | `EBADMSG`     | 74    |
| `EAGAIN`       | 11    | `EMSGSIZE`    | 90    |
| `EACCES`       | 13    | `EOPNOTSUPP`  | 95    |
| `EFAULT`       | 14    | `ECONNRESET`  | 104   |
| `EBUSY`        | 16    | `ECONNREFUSED`| 111   |
| `EEXIST`       | 17    | `ESPIPE`      | 29    |
| `EFBIG`        | 27    |               |       |

## 2. Capabilities a process holds

Every process is an *agent* of the kernel holding capabilities copied, with
fewer or equal rights, from the Linux personality's. What a process gets at
spawn depends on whether it may write the volume (a *writer*) or only read
it (a *reader*); a capability is only given if the machine has the object
(a GPU, a NIC, ...).

| kind | name            | writer               | reader       | what it gates |
|------|-----------------|----------------------|--------------|---------------|
| 1    | `VOLUME`        | READ, WRITE, EXECUTE | READ         | files; EXECUTE: directory snapshots (section 5) |
| 2    | `GPU`           | READ, WRITE          | READ         | `/dev/dri/*` |
| 3    | `NTSYNC`        | READ, WRITE          | READ         | `/dev/ntsync` |
| 4    | `BLOCK_LANE`    | READ, WRITE          | READ         | `/dev/nvme-lane` |
| 5    | `ATTEST`        | READ, EXECUTE        | READ, EXECUTE| `/dev/aetherion-attest` |
| 6    | `INPUT`         | READ                 | READ         | `/dev/input/event*` |
| 7    | `POWER`         | EXECUTE              | —            | `reboot` |
| 8    | `NET`           | READ, WRITE, EXECUTE | READ         | `/dev/aetherion-net` |
| 9    | `NET_POLICY`    | READ, WRITE          | READ         | `/dev/aetherion-net` policy ioctls |
| 10   | `APP_NAMESPACE` | WRITE                | —            | registering `app.*` intents (section 3) |
| 11   | `LOGS`          | READ, WRITE          | READ         | `/dev/aetherion-logs` (the boot stick's record files) |
| 12   | `INET_PROVIDER` | EXECUTE              | —            | registering as the `/dev/aetherion-inet` network provider |
| 13   | `KERNEL_LOG`    | READ                 | —            | `/dev/kmsg` and `syslog(2)` (the kernel's record log, read-only) |
| 14   | `DATA_VOLUME`   | READ, WRITE, EXECUTE | READ         | files under `/data` (the boot stick's persistent volume, when it has one); EXECUTE: directory snapshots there and unlocking an encrypted one (`/dev/aetherion-data`, `aetherion-data.md`). A forked child's never carries EXECUTE |
| 15   | `WX_COMPAT`     | EXECUTE              | —            | `prctl(PR_AETHERION_WX, ENABLE)`: private W+X mappings (`aetherion-compat.md` section 2). Not in a process's default child scope: a forked child holds it only after `SET_CHILD_SCOPE(15, EXECUTE)`; `SET_CHILD_SCOPE(0, ..)` leaves kind 15 unchanged |
| 16   | `INTENT`        | EXECUTE              | EXECUTE      | calling one intent (one capability per intent) |

A process starts with one `INTENT` capability per kernel intent
(`sys.status`, `agent.query`); it gains more when a handler grants it one or
when it first calls a `PUBLIC` intent (section 3.6).

Revocation cascades: every capability of a process is derived from the
personality's, so when the kernel revokes the personality's capability, the
copies of every process (parents and children alike) go with it.

## 3. `/dev/aetherion-bus`

* Path `/dev/aetherion-bus`, character device **misc 10:243**. Any process may
  open it; each command is checked against the process's capabilities.
* `write` sends exactly **one command record**; `read` returns exactly
  **one event record**. Records are self-delimiting (their header carries
  their length). Offsets (`pwrite`/`pread`) → `ESPIPE`.
* `read` with a buffer smaller than the next event → `EINVAL` (the event
  stays queued: size the buffer with `FIONREAD`, or use 16 KiB, which holds
  any event). With nothing queued `read` blocks, or fails with `EAGAIN` on an
  `O_NONBLOCK` descriptor.
* `poll`/`epoll`: `POLLIN` while an event is queued; `POLLOUT` always.
* `ioctl(FIONREAD)` (0x541B) stores, as an `int`, the byte length of the next
  event (0 if none).
* Every open description has its own event queue. `fork` and `dup` share the
  description (and its queue, intents and calls); its last close ends them
  (section 3.8).

### 3.1 Record header (16 bytes)

| offset | size | field | meaning |
|--------|------|-------|---------|
| 0      | 4    | `op`  | command or event code |
| 4      | 4    | `len` | length of the whole record, header included: a multiple of 8, equal to the `write` size, at most 73728 (72 KiB; larger → `EMSGSIZE`) |
| 8      | 8    | `tag` | chosen by the client for `CALL` / `DESCRIBE`, echoed in their `REPLY` / `SCHEMA`; *zero* in every other command; 0 in `DELIVERY` |

Commands (client → kernel): `CALL` 1, `REGISTER` 2, `ANSWER` 3, `GRANT` 4,
`RETIRE` 5, `DESCRIBE` 6. Events (kernel → client): `REPLY` 0x81,
`DELIVERY` 0x82, `SCHEMA` 0x83. A record with an unknown `op`, a wrong
`len`, non-zero padding or *zero* fields, or trailing bytes → `EINVAL`.

On success `write` returns `len`; nothing is ever partially accepted.

### 3.2 Names and types

* An intent name is two or more dot-separated identifiers, at most 64
  bytes; an identifier is 1..32 bytes of `[a-z0-9_]` starting with
  `[a-z]`. Field names are single identifiers. Ring-3 processes register
  names under `app.` only.
* Field types:

| code | type    | value encoding |
|------|---------|----------------|
| 1    | `u64`   | 8 bytes |
| 2    | `i64`   | 8 bytes, two's complement |
| 3    | `bool`  | 8 bytes, value 0 or 1 |
| 4    | `str`   | UTF-8, length 0..=max (max ≤ 4096) |
| 5    | `bytes` | raw, length 0..=max (max ≤ 4096) |

### 3.3 Field (TLV), 8-byte header + value

| offset | size | field   | meaning |
|--------|------|---------|---------|
| 0      | 1    | `index` | the field's index in the intent's schema (0-based) |
| 1      | 1    | `type`  | type code (must match the schema) |
| 2      | 2    | `len`   | value length: 8 for `u64`/`i64`/`bool`, 0..=4096 for `str`/`bytes` |
| 4      | 4    | *zero*  | |
| 8      | pad8(`len`) | value, padded | |

Fields appear in **strictly increasing** `index` order. Optional fields may
be left out; a missing required field, a type mismatch, a value longer than
the schema's `max` or invalid UTF-8 in a `str` → `EINVAL`.

### 3.4 Field spec, 8-byte header + name

| offset | size | field      | meaning |
|--------|------|------------|---------|
| 0      | 1    | `type`     | type code |
| 1      | 1    | `required` | 0 or 1 |
| 2      | 2    | `max`      | `str`/`bytes`: maximum length 1..=4096; other types: 0 |
| 4      | 2    | `name_len` | field-name length |
| 6      | 2    | *zero*     | |
| 8      | pad8(`name_len`) | field name, padded | |

### 3.5 Commands

**`CALL` (1)** — invoke an intent. `tag` is echoed in its `REPLY`.

| offset | size | field |
|--------|------|-------|
| 16     | 2    | `name_len` |
| 18     | 2    | `nfields` (0..=16) |
| 20     | 4    | *zero* |
| 24     | pad8(`name_len`) | intent name, padded |
| …      |      | `nfields` fields (3.3) |

Needs EXECUTE on the intent (an `INTENT` capability), or the intent being
`PUBLIC`. On success `write` returns once the call is admitted (validated
and audited); its answer comes later as a `REPLY` with the same `tag`. A
kernel intent is answered at once: its `REPLY` is queued before `write`
returns. Errors: `ENOENT` (no such intent), `EACCES` (no EXECUTE; audited
`IntentDenied`), `EINVAL` (fields do not match the schema; audited
`IntentRejected`), `EAGAIN` (64 calls of this description are already
unanswered, or the handler has 256 events queued), `ECONNREFUSED` (the
handler went away while the call was admitted).

**`REGISTER` (2)** — serve a new intent from this description.

| offset | size | field |
|--------|------|-------|
| 16     | 2    | `name_len` |
| 18     | 2    | `version` |
| 20     | 1    | `nfields` (1..=16) |
| 21     | 1    | `flags`: bit 0 `PUBLIC` (any process may call it); other bits *zero* |
| 22     | 2    | *zero* |
| 24     | pad8(`name_len`) | intent name, padded |
| …      |      | `nfields` field specs (3.4); field `i` has index `i` |

Needs WRITE on the `APP_NAMESPACE` capability (writers only); the process
becomes the intent's handler (audited `SchemaRegistered`). Errors: `EPERM`
(name not under `app.`), `EACCES` (no `app` WRITE), `EEXIST` (name taken),
`ENOSPC` (16 intents served by this description), `EINVAL` (bad name, specs
or flags).

**`ANSWER` (3)** — answer a `DELIVERY`.

| offset | size | field |
|--------|------|-------|
| 16     | 8    | `token` (from the `DELIVERY`) |
| 24     | 8    | `result` (`i64`, passed to the caller as is) |
| 32     | 4    | `n`: reply data length, 0..=4096 |
| 36     | 4    | *zero* |
| 40     | pad8(`n`) | reply data, padded |

Each token is answered once, from the description it was delivered to;
otherwise `ENOENT`. Audited `IntentHandled` in the handler's chain.

**`GRANT` (4)** — give another process EXECUTE on an intent this description
serves.

| offset | size | field |
|--------|------|-------|
| 16     | 4    | `pid` |
| 20     | 4    | `rights`: must be 4 (EXECUTE) |
| 24     | 2    | `name_len` |
| 26     | 6    | *zero* |
| 32     | pad8(`name_len`) | intent name, padded |

Errors: `ENOENT` (not served by this description), `ESRCH` (no such
process), `EINVAL` (`rights` ≠ 4).

**`RETIRE` (5)** — stop serving an intent: it is removed from the bus, every
capability to it becomes invalid, and every unanswered call to it gets a
`REPLY` with result `-ECONNRESET`.

**`DESCRIBE` (6)** — ask for an intent's schema; the answer is a `SCHEMA`
event with the same `tag`. Discovery conveys no authority. Errors: `ENOENT`,
`EAGAIN` (256 events queued here).

`RETIRE` and `DESCRIBE` share one body:

| offset | size | field |
|--------|------|-------|
| 16     | 2    | `name_len` |
| 18     | 6    | *zero* |
| 24     | pad8(`name_len`) | intent name, padded |

### 3.6 Events

**`REPLY` (0x81)** — the answer to a `CALL` (`tag` = the call's).

| offset | size | field |
|--------|------|-------|
| 16     | 8    | `result` (`i64`; negative: an errno, e.g. `-ECONNRESET`) |
| 24     | 4    | `n`: data length (0..=4096; always 0 for kernel intents) |
| 28     | 4    | *zero* |
| 32     | pad8(`n`) | data, padded |

**`DELIVERY` (0x82)** — a call to an intent this description serves
(`tag` 0).

| offset | size | field |
|--------|------|-------|
| 16     | 8    | `token` (answer with it) |
| 24     | 4    | `pid` of the caller |
| 28     | 2    | `name_len` |
| 30     | 2    | `nfields` |
| 32     | pad8(`name_len`) | intent name, padded |
| …      |      | `nfields` fields (3.3), as the caller sent them |

**`SCHEMA` (0x83)** — the answer to a `DESCRIBE` (`tag` = the request's).

| offset | size | field |
|--------|------|-------|
| 16     | 2    | `name_len` |
| 18     | 2    | `version` |
| 20     | 1    | `nfields` |
| 21     | 1    | `flags`: bit 0 `PUBLIC`, bit 1 `RING3` (served by a process), bit 2 `CALLABLE` (this process may call it now) |
| 22     | 2    | *zero* |
| 24     | pad8(`name_len`) | intent name, padded |
| …      |      | `nfields` field specs (3.4) |

### 3.7 Kernel intents

Answered by the kernel at once, `REPLY` data always empty:

| intent        | fields | `result` |
|---------------|--------|----------|
| `sys.status`  | 0 `verbose`: `bool`, optional | milliseconds since boot |
| `agent.query` | 0 `agent`: `u64`, required; 1 `question`: `str` (max 512), required | 1 if that agent is alive, `-ESRCH` otherwise |

### 3.8 Ring-3 intents

* A writer `REGISTER`s `app.<name>`; it holds the intent's original
  capability. Other processes may call it only after it `GRANT`s them
  EXECUTE, unless it registered the intent `PUBLIC`: then a caller's first
  `CALL` gives it an EXECUTE capability of its own (listed by `LIST`).
* Calls are delivered to the serving description in order. The handler reads
  `DELIVERY` events and writes one `ANSWER` per token, in any order.
* When the last reference to a serving description closes (explicitly, or
  because its process exited), its intents are retired as by `RETIRE`; when
  a calling description closes, its unanswered calls are forgotten (their
  tokens then answer `ENOENT`).
* Audit, in the kernel's hash-chained per-agent logs: `IntentSent`,
  `IntentDenied`, `IntentRejected` in the caller's; `IntentHandled` in the
  handler's; `SchemaRegistered` in the registering process's.

### 3.9 Example: `sys.status`

A `CALL` with tag 7 and no fields (40 bytes):

```
01 00 00 00  28 00 00 00  07 00 00 00 00 00 00 00   op=CALL len=40 tag=7
0a 00 00 00  00 00 00 00                            name_len=10 nfields=0
73 79 73 2e 73 74 61 74 75 73 00 00 00 00 00 00     "sys.status", padded
```

and its `REPLY` (32 bytes), here 7415 ms after boot:

```
81 00 00 00  20 00 00 00  07 00 00 00 00 00 00 00   op=REPLY len=32 tag=7
f7 1c 00 00 00 00 00 00                             result=7415
00 00 00 00  00 00 00 00                            n=0
```

## 4. `prctl(PR_AETHERION_CAPS, op, a, b)`

`PR_AETHERION_CAPS` = **0x50430001**. The remaining `prctl` arguments are
ignored.

| op | name              | `a`              | `b`                | returns |
|----|-------------------|------------------|--------------------|---------|
| 1  | `LIST`            | buffer address   | capacity (entries, ≤ 4096) | number of capabilities held |
| 2  | `RESTRICT`        | kind (1..=14)    | rights to keep     | 0 |
| 3  | `SET_CHILD_SCOPE` | kind (1..=14, 16), or 0 = every kind | rights mask | 0 |
| 4  | `GET_CHILD_SCOPE` | kind (1..=14, 16) | —                 | the mask |
| 5  | `RESTRICT_DIRS`   | entries address  | count (1..=64)     | 0 |
| 6  | `SCOPE_PATH`      | scope handle     | buffer address; `c` = its length | path length |

(`SCOPE_PATH` takes a third argument `c`, the fifth `prctl` argument.)

**`LIST`** writes up to `capacity` entries of 16 bytes and returns how many
the process holds (which may be more than `capacity`):

| offset | size | field |
|--------|------|-------|
| 0      | 4    | `kind` (section 2) |
| 4      | 4    | `rights` (READ 1, WRITE 2, EXECUTE 4); bit 8 (`0x100`) set: a directory scope of the volume (`VOLUME`) or of `/data` (`DATA_VOLUME`) |
| 8      | 8    | `handle`: the capability's handle in the process's table (stable while it lives) |

Entries come in kind order, `INTENT` entries last. A process restricted to
directories (`RESTRICT_DIRS`, or Linux's Landlock) lists one `VOLUME` entry
per directory scope, each marked with bit 8, instead of the whole-volume one
(a scope under `/data` is a `DATA_VOLUME` entry). Only live capabilities are
listed (one the kernel revoked, or an intent whose handler retired it, is
not).

**`RESTRICT(kind, keep)`** replaces the process's capability of that kind by
one with `rights & keep`, irreversibly (a later `RESTRICT` can only remove
more; asking for more is a successful no-op). `keep` = 0 drops the
capability. Descriptors opened before keep the rights they were opened
with. Errors: `EINVAL` (kind outside 1..=14, or bits other than 1, 2, 4),
`ENOENT` (not held), `EBUSY` (something is derived from it, e.g. a Win32
handle; close those first). Restricting `VOLUME` to drop WRITE makes the
process a reader for every later check. A restricted process cannot be
checkpointed (`EOPNOTSUPP`).

On a process restricted to directories, `RESTRICT(VOLUME, keep)` keeps at
most `keep` in every scope of the root volume, `RESTRICT(DATA_VOLUME, keep)`
in every scope under `/data`.

**`RESTRICT_DIRS(entries, count)`** confines the process's volume to
directories (or single files), irreversibly. Each entry is 8 bytes: `i32
fd` (an open descriptor of a volume directory or file) and `u32 rights`
(READ 1, WRITE 2; EXECUTE is ignored: a scope never takes snapshots).
The process then holds one directory-scoped capability (`Object::VolumeDir`)
per directory instead of its whole-volume one. Everything it opens, lists,
creates, changes or runs must lie beneath a scope with the rights it needs,
checked by AetherionFS by object along the path after every symbolic link
was followed (so a link inside a scope cannot lead out, and a scope follows
its directory when it is renamed); creating, removing or renaming an entry
needs its *parent* in scope, so the scope's own directory is never moved or
removed through it. `rename` or a link between two scopes fails `EXDEV`.
Path lookups and `stat` work anywhere on the volume. `/proc`, `/sys` and
`/dev` are not scoped (their own capabilities decide). `/data` is a volume
of its own: an entry at or under it scopes `DATA_VOLUME`, and the process
always gets a `/data` scope with what the restriction allows at `/data`
itself (as for any directory: an entry on `/` reaches it, and an access
class the restriction does not handle stays open), so the deepest scope of
a path is always one of the path's volume. It stacks: a path
keeps the intersection of what every restriction gave it (the rights of
the deepest entry containing it, which include its ancestors'). The same
mechanism serves Linux's Landlock (ABI 3, filesystem rules:
`landlock_create_ruleset` / `landlock_add_rule` / `landlock_restrict_self`,
syscalls 444-446). Scopes are inherited by `fork` (masked by the child
scope's `VOLUME` rights) and kept by `execve`; descriptors opened before
keep their access. The whole process is restricted (Linux's Landlock
restricts the calling thread). `prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)`,
which Landlock users call first, answers as on Linux (a per-process flag,
never cleared, kept by `fork` and `execve`, `NoNewPrivs:` in
`/proc/<pid>/status`); neither restriction requires it, as Linux does not
for a process with `CAP_SYS_ADMIN` (every process here is uid 0). Errors: `EINVAL` (count 0 or above 64, a bad
rights value, a descriptor not on the volume), `EBADF`, `EACCES` (the
personality no longer holds the volume: the process keeps no volume
capability at all). A restricted process cannot be checkpointed.

**`SCOPE_PATH(handle, buf, len)`** writes the path of the scope with that
`LIST` handle, NUL-terminated, and returns its length (without the NUL).
`ERANGE` if `len` is too small, `ENOENT` for a handle that is no scope.

**`SET_CHILD_SCOPE(kind, mask)`** sets, per kind, the most a process forked
from now on (`fork`, `vfork`, `clone` of a process; inherited across
`execve`) may hold: each child capability gets
`default rights ∩ parent's current rights ∩ mask`. Kind 16 (`INTENT`):
mask without EXECUTE gives children no intent capabilities at all. The
child inherits the scope. A child whose `VOLUME` rights lack WRITE is a
reader (section 2) for every other kind too. Errors: `EINVAL` (unknown
kind, bits other than 1, 2, 4). The default scope is 7 for every kind.

**`GET_CHILD_SCOPE(kind)`** returns the mask.

`execve` keeps the process's capabilities and scope.

**`/data`.** When the boot stick carries an Aetherion data partition, its
AetherionFS volume is mounted at `/data` (listed in `/proc/mounts`, `st_dev`
`0x0802` where the root volume's is `0x0801`, inode numbers of its own).
`DATA_VOLUME` gates it as `VOLUME` gates the root: a writer gets READ,
WRITE and EXECUTE, a reader READ. `rename` between the two volumes fails
`EXDEV`; a symbolic link on one may name a path on the other (an absolute
target, or `..` at the root of `/data`, continues on the root volume).
Without a data partition `/data` is whatever the root volume holds there and
no `DATA_VOLUME` capability is given.

## 5. Directory snapshots: `'P'` ioctls on a directory descriptor

Open a directory of the AetherionFS volume (`open(path, O_RDONLY |
O_DIRECTORY)`) and issue:

| ioctl           | number       | argument | volume rights |
|-----------------|--------------|----------|---------------|
| `SNAP_CREATE`   | `0x80285010` (`_IOR('P', 0x10, 40)`)  | out: `struct ophanim_snap` | EXECUTE |
| `SNAP_ROLLBACK` | `0x40085011` (`_IOW('P', 0x11, 8)`)   | in: `u64 id` | WRITE + EXECUTE |
| `SNAP_LIST`     | `0xC0105012` (`_IOWR('P', 0x12, 16)`) | in/out: `struct aetherion_snap_list` | READ |
| `SNAP_DROP`     | `0x40085013` (`_IOW('P', 0x13, 8)`)   | in: `u64 id` | WRITE + EXECUTE |

```
struct ophanim_snap {          /* 40 bytes */
    u64 id;                    /*  0: snapshot id */
    u8  digest[32];            /*  8: BLAKE3 content digest of the directory */
};
struct aetherion_snap_list {     /* 16 bytes */
    u64 buf;                   /*  0: in: address of capacity * 48 bytes */
    u32 capacity;              /*  8: in: entries, <= 64 */
    u32 count;                 /* 12: out: snapshots of this directory */
};
struct aetherion_snap_entry {    /* 48 bytes, at buf */
    u64 id;                    /*  0 */
    u64 generation;            /*  8: volume generation the snapshot captured */
    u8  digest[32];            /* 16: content digest of the directory then */
};
```

Semantics:

* A directory under `/data` snapshots the `/data` volume (`DATA_VOLUME`
  rights); its ids are that volume's.
* A snapshot belongs to the **directory object** the descriptor names (its
  *scope*); other directories neither list nor roll back to it. If the
  directory is no longer at the path it was opened by, every request →
  `ENOENT`.
* `SNAP_CREATE` commits pending writes, then takes an O(1) AetherionFS
  snapshot of the whole volume and returns its id and the scope's content
  digest (BLAKE3 over every entry's name and kind and every file's
  contents in the subtree; object numbers, timestamps and permission bits
  are left out; nesting deeper than 64 → `EFBIG`).
* `SNAP_ROLLBACK` rewinds the scope, and nothing else, to the snapshot (one
  commit); files and directories created since disappear, deleted ones come
  back, changed ones get their old contents. It then checks that the scope's
  digest equals the snapshot's (`EBADMSG` otherwise). Files outside the scope
  are never touched. Descriptors open inside the scope should be re-opened.
  Refused with `EBUSY` while any `MAP_SHARED` file mapping (a shared file
  cache) exists in the personality: the cache would keep serving the old
  bytes.
* `SNAP_LIST` copies up to `capacity` entries and sets `count`.
* `SNAP_DROP` deletes the snapshot (its blocks are freed by the volume's
  garbage collection).
* At most **64** Ring-3 snapshots exist per volume (`SNAP_CREATE` →
  `ENOSPC`); drop the ones you no longer need.
* On an NVMe volume snapshots persist across reboots; on the volatile RAM
  root (`/boot/rootfs.img`) they last as long as the boot, like everything
  else written there.
* Audit, in the process's chain: `SnapshotCreated` (create) and
  `SnapshotRolledBack` (rollback).
* Errors: `ENOTTY` (descriptor is not a volume directory), `EACCES` (rights
  missing), `ENOENT` (no such snapshot of this directory), `ENOSPC`, `EBUSY`,
  `EBADMSG`, `EFBIG`, `EROFS` (no writable volume), `EINVAL` (`capacity` >
  64), `EFAULT` (bad buffer).

## 6. Not checkpointable

A process holding a `/dev/aetherion-bus` descriptor, a restricted process, a
process forked under a narrowed scope, and one holding intent capabilities
beyond the kernel's cannot be checkpointed (`snap.create` → `EOPNOTSUPP`): a
restore would hand back capabilities it no longer had.
