# `/dev/aetherion-net` — Ring-3 ABI

Status: stable from Aetherion v3.2.0. This document is the whole interface: a
client can be written from it alone, without reading or linking any Aetherion
crate.

`/dev/aetherion-net` gives a user-space network service two things:

* **Lanes**: shared-memory rings over which it sends and receives frames on
  one of the NICs the kernel drives (VirtIO-Net, Realtek RTL8125). A lane is
  either a **stream lane** (PCM1 framed UDP streams of the Aetherion mesh) or
  a **raw lane** (whole Ethernet II frames for a user-space TCP/IP stack).
* **The blackhole policy**: the kernel's first-match packet filter, which a
  service may list and tighten (never loosen).

The NIC registers, descriptor rings and DMA stay in the kernel. The service
never sees a device address.

## 1. Conventions

* All integers are **little-endian** unless a field says *BE* (network byte
  order). Offsets and sizes are in bytes. `u8`/`u16`/`u32`/`u64`/`i64` are
  unsigned/signed fixed-width integers.
* Fields marked *zero* must be zero on input (otherwise `EINVAL`) and are
  zero on output.
* Ioctl numbers use the Linux generic encoding:
  `dir << 30 | size << 16 | type << 8 | nr`, with `dir` 0 = none,
  1 = write (user → kernel), 2 = read (kernel → user), 3 = both. The type is
  `'N'` (0x4E) throughout.
* A failing system call returns `-1` with `errno` set (raw syscall: `-errno`).
  Ring completions carry negative errno values in their `result`.

errno values used here (x86-64 Linux numbering):

| name       | value | name        | value |
|------------|-------|-------------|-------|
| `EPERM`    | 1     | `EBUSY`     | 16    |
| `ENOENT`   | 2     | `ENODEV`    | 19    |
| `EIO`      | 5     | `EINVAL`    | 22    |
| `EBADF`    | 9     | `EMFILE`    | 24    |
| `EAGAIN`   | 11    | `ENOTTY`    | 25    |
| `ENOMEM`   | 12    | `ENOSPC`    | 28    |
| `EACCES`   | 13    | `EMSGSIZE`  | 90    |
| `EFAULT`   | 14    |             |       |

## 2. The device and its authority

* Path `/dev/aetherion-net`, character device **misc 10:242**.
* Every Aetherion process carries capabilities given at spawn. Two of them
  matter here:

| capability  | rights a process gets                        | what they allow |
|-------------|----------------------------------------------|-----------------|
| *Net*       | READ, or READ + WRITE + EXECUTE for processes that may write the volume | READ: `open`, `STATUS`, `NIC_INFO`. READ + WRITE + EXECUTE: `OPEN` (stream or raw lane), `SET_IPV4` |
| *NetPolicy* | READ, or READ + WRITE for processes that may write the volume | READ: `POLICY_LIST`. WRITE: `POLICY_ADD`, `POLICY_DEL` |

  A process may give up rights for itself and its children through
  `prctl(PR_AETHERION_CAPS)` (see `docs/abi/aetherion-bus.md`), never gain them.
* Rights are checked on every ioctl, not only at `open`: if the kernel revokes
  the Net capability, every lane opened through it is closed and further
  ioctls answer `EACCES`.
* `open(2)` of the device without a Net capability: `ENODEV`; with one that
  lacks READ: `EACCES`.

## 3. Ioctls

### 3.1 Summary

On the **device** descriptor:

| name          | number       | argument                          | needs |
|---------------|--------------|-----------------------------------|-------|
| `STATUS`      | `0x80184E01` | `u64[3]` out                      | Net READ |
| `OPEN`        | `0x40404E02` | `struct aetherion_net_open` in (64) | Net READ+WRITE+EXECUTE |
| `NIC_INFO`    | `0xC0304E05` | `struct aetherion_net_nic_info` in/out (48) | Net READ |
| `POLICY_ADD`  | `0xC0604E06` | `struct aetherion_net_rule` in/out (96) | NetPolicy WRITE |
| `POLICY_DEL`  | `0x40084E07` | `u64` rule id in                  | NetPolicy WRITE |
| `POLICY_LIST` | `0xC0104E08` | `struct aetherion_net_rule_list` in/out (16) | NetPolicy READ |

On a **lane** descriptor (the one `OPEN` returns):

| name       | number       | argument                               | needs |
|------------|--------------|----------------------------------------|-------|
| `INFO`     | `0x80304E03` | `struct aetherion_net_lane_info` out (48) | (the descriptor) |
| `ENTER`    | `0x00004E04` | none                                   | (the descriptor) |
| `SET_IPV4` | `0x40104E09` | `struct aetherion_net_ipv4` in (16)      | Net READ+WRITE+EXECUTE, raw lane only |

Any other request: `ENOTTY`. An unreadable or unwritable argument: `EFAULT`.

### 3.2 `STATUS`

Writes three `u64`:

| offset | field     | meaning |
|--------|-----------|---------|
| 0      | `nics`    | NICs the mesh drives (indices `0 .. nics`) |
| 8      | `streams` | mesh streams open system-wide (every lane is one) |
| 16     | `blocked` | packets the blackhole has dropped since boot |

### 3.3 `OPEN` and `struct aetherion_net_open` (64 bytes)

| offset | size | field         | stream lane (`mode` 0) | raw lane (`mode` 1) |
|--------|------|---------------|------------------------|---------------------|
| 0      | 4    | `nic`         | NIC index              | NIC index |
| 4      | 2    | `local_port`  | local UDP port         | zero |
| 6      | 2    | `remote_port` | peer UDP port          | zero |
| 8      | 4    | `remote_ip`   | peer IPv4 address (byte 8 is the first octet) | zero |
| 12     | 1    | `receive`     | 0: send only; 1: receive on this NIC too | must be 1 |
| 13     | 1    | `auth`        | 0: no session; 1: initiate the ML-KEM-768 handshake; 2: respond | must be 0 |
| 14     | 1    | `has_psk`     | 1: `psk` is mixed into the session (needs `auth` 1 or 2) | must be 0 |
| 15     | 1    | `pad`         | zero                   | zero |
| 16     | 32   | `psk`         | pre-shared key, or anything when `has_psk` is 0 | ignored |
| 48     | 1    | `mode`        | 0                      | 1 |
| 49     | 15   | `reserved`    | zero                   | zero |

Returns a new **lane descriptor** (close-on-exec). Errors:

| errno     | cause |
|-----------|-------|
| `EINVAL`  | a field out of range, non-zero `pad`/`reserved`, `has_psk` without `auth`, a raw lane with a non-zero port/address, `receive` 0, `auth` or `has_psk` |
| `EACCES`  | the Net capability lacks READ+WRITE+EXECUTE |
| `ENODEV`  | no Net capability |
| `ENOENT`  | no NIC `nic` |
| `EBUSY`   | the NIC already has a raw lane (raw), or a receiving stream (stream with `receive` 1), or `local_port` is taken |
| `EMFILE`  | the process already holds 16 lanes, or its descriptor table is full |
| `ENOMEM`  | the lane's memory could not be allocated or charged |

One NIC carries at most one receiving stream lane **and** at most one raw
lane at the same time; they coexist (section 6.3 says which frames go where).

### 3.4 `INFO` and `struct aetherion_net_lane_info` (48 bytes)

| offset | size | field         | value in v3.2.0 | meaning |
|--------|------|---------------|-----------------|---------|
| 0      | 4    | `sq_entries`  | 64              | submission-queue entries (a power of two) |
| 4      | 4    | `cq_entries`  | 128             | completion-queue entries (a power of two) |
| 8      | 8    | `cq_offset`   | 2176            | byte offset of the CQ inside the ring mapping |
| 16     | 8    | `ring_bytes`  | 8192            | length to map at offset `RING` |
| 24     | 8    | `tx_bytes`    | 65536           | length to map at offset `TX` (32 slots) |
| 32     | 8    | `rx_bytes`    | 131072, or 0    | length to map at offset `RX` (64 slots); 0 for a send-only stream lane |
| 40     | 8    | `stream`      | —               | the kernel's id of this lane (diagnostics, audit records) |

Clients should take every size from `INFO` rather than hard-coding the
values above.

### 3.5 `ENTER`

Wakes the kernel's data plane after the client published submissions.
Without it, submissions are still picked up at the data plane's next
periodic round, which can be much later. Always returns 0.

### 3.6 `SET_IPV4` and `struct aetherion_net_ipv4` (16 bytes)

| offset | size | field      | meaning |
|--------|------|------------|---------|
| 0      | 4    | `addr`     | the IPv4 address the service now uses on this NIC (e.g. its DHCP lease) |
| 4      | 6    | `gw_mac`   | the gateway's MAC, or all zero for none |
| 10     | 6    | `reserved` | zero |

Valid only on a raw lane (otherwise `EINVAL`). `addr` must not be
`0.0.0.0`, `255.255.255.255` or `>= 224.0.0.0` and `gw_mac` must be a
unicast MAC (`EINVAL`); another NIC already using `addr` gives `EBUSY`.

The address becomes the NIC's mesh address: PCM1 stream lanes on that NIC
send from it and claim UDP frames to it, and the gateway MAC is the
next hop for their peers outside the link. The raw lane itself is not
affected: its frames are sent as written. When the raw lane closes, the NIC
gets back the address it had before (`10.77.0.(nic + 1)`) and no gateway.

### 3.7 `NIC_INFO` and `struct aetherion_net_nic_info` (48 bytes)

The caller fills `nic`; the kernel writes the whole structure back.

| offset | size | field        | meaning |
|--------|------|--------------|---------|
| 0      | 4    | `nic`        | in: NIC index (out: the same) |
| 4      | 4    | `flags`      | bit 0 link up, bit 1 a raw lane is open, bit 2 a stream lane receives; other bits zero |
| 8      | 6    | `mac`        | MAC address |
| 14     | 2    | `mtu`        | IP MTU (1500) |
| 16     | 4    | `speed_mbps` | link speed, 0 if unknown |
| 20     | 4    | `ipv4`       | the NIC's current mesh address (see `SET_IPV4`) |
| 24     | 16   | `driver`     | NUL-padded ASCII driver name (`virtio-net`, `rtl8125`), at most 15 characters |
| 40     | 8    | `reserved`   | zero |

Errors: `ENODEV` no such NIC (or no Net capability), `EACCES` no READ.

### 3.8 Policy ioctls and `struct aetherion_net_rule` (96 bytes)

| offset | size | field         | meaning |
|--------|------|---------------|---------|
| 0      | 4    | `id`          | out: rule id (ignored on input) |
| 4      | 1    | `dir`         | 0 outbound, 1 inbound, 2 both |
| 5      | 1    | `action`      | 0 allow, 1 block (`POLICY_ADD` accepts 1 only) |
| 6      | 1    | `proto`       | IP protocol number (6 TCP, 17 UDP, 1 ICMP), 0 = any |
| 7      | 1    | `prefix`      | remote prefix length, 0..=32 (0 = any address) |
| 8      | 4    | `remote`      | remote IPv4 network (first octet at byte 8) |
| 12     | 2    | `port_lo`     | remote port range, inclusive (0..=65535 = any) |
| 14     | 2    | `port_hi`     | |
| 16     | 4    | `flags`       | in: bit 0 `FIRST` (insert in front instead of at the end); out: bit 1 `BUILTIN`, bit 2 `USER` |
| 20     | 4    | `pattern_len` | 0..=64 |
| 24     | 8    | `hits`        | out: packets the rule decided (ignored on input) |
| 32     | 64   | `pattern`     | payload substring (first `pattern_len` bytes; the rest zero) |

**`POLICY_ADD`** adds a **block** rule and writes the record back with `id`
and `flags = USER` filled in. Errors: `EPERM` an allow rule, `EINVAL` a field
out of range (`dir > 2`, `action > 1`, `prefix > 32`, `port_lo > port_hi`,
`pattern_len > 64`, flags other than `FIRST`), `ENOSPC` 32 Ring-3 rules
already in the table (or the table's 64 rules), `EACCES` no WRITE.

**`POLICY_DEL`** takes a `u64` rule id and removes that rule. Only rules added
through `POLICY_ADD` (by any process) can be removed. Errors: `ENOENT` no such
rule, `EPERM` a built-in or kernel rule, `EACCES` no WRITE.

**`POLICY_LIST`** uses `struct aetherion_net_rule_list` (16 bytes):

| offset | size | field      | meaning |
|--------|------|------------|---------|
| 0      | 8    | `buf`      | user address of an array of `capacity` rule records |
| 8      | 4    | `capacity` | 0..=64 (more: `EINVAL`) |
| 12     | 4    | `count`    | out: rules in the table (may exceed `capacity`) |

The first `min(count, capacity)` rules are written to `buf` in evaluation
order. `capacity` 0 only reports `count`.

**Matching.** Every frame the kernel would send or deliver is judged by the
first rule (in table order) that matches all of: direction; `remote` masked
by `prefix`; remote port in `port_lo..=port_hi`; `proto` (0 matches any,
including ARP); and the pattern, which must occur in the L4 payload as an
ASCII case-insensitive substring (an empty pattern always matches). No match
means allow. A block verdict drops the frame before it reaches the device
(outbound) or the lane (inbound) and is audited. The *remote* endpoint is the
destination for outbound frames and the source for inbound ones; ARP frames
are judged with the ARP target (out) or sender (in) address, port 0,
protocol 0 and an empty payload; ICMP has port 0.

The kernel's five built-in rules are always present and can never be
removed (ids 1..=5 on a fresh boot):

| dir | ports        | pattern             | blocks |
|-----|--------------|---------------------|--------|
| out | 4317..=4318  | —                   | OpenTelemetry (OTLP) |
| out | 8125..=8126  | —                   | StatsD |
| out | 9411         | —                   | Zipkin |
| out | any          | `telemetry`         | |
| out | any          | `analytics/collect` | |

After the table, a kernel-loaded filter extension may also drop the frame,
with the same effect as a block rule.

## 4. Lane memory

A lane descriptor is mapped with `mmap(addr, length, prot, MAP_SHARED, fd,
offset)`:

| offset (`RING`/`TX`/`RX`) | value       | length         | allowed `prot` |
|---------------------------|-------------|----------------|----------------|
| `RING`                    | `0`         | `ring_bytes`   | read + write |
| `TX`                      | `1 << 32`   | `tx_bytes`     | read + write |
| `RX`                      | `2 << 32`   | `rx_bytes`     | **read only** |

* `MAP_PRIVATE`: `EINVAL`. `PROT_EXEC`: `EACCES`. `PROT_WRITE` on `RX`:
  `EACCES`. Any other offset, or `RX` on a send-only lane: `EINVAL`.
* These mappings cannot be `mprotect`ed or `mremap`ed. They stay valid after
  the lane closes (the memory is kept until unmapped), but nothing serves
  them any more.
* Slots are 2048 bytes: slot `i` of `TX` starts at `i * 2048` (32 slots), slot
  `i` of `RX` at `i * 2048` (64 slots).

For a stream lane with `receive` 1, `RX` is the NIC's receive area: the
device writes frames into it directly. For a raw lane, `RX` is the lane's
own area, into which the kernel copies frames. Either way Ring 3 only reads
it.

## 5. The ring

The `RING` mapping holds a **submission queue (SQ)**, written by the client
and read by the kernel, and a **completion queue (CQ)**, written by the
kernel and read by the client. Both start at all zeroes.

### 5.1 Queue layout

Each queue is a 128-byte header followed by its entries:

| offset in the queue | size | content |
|---------------------|------|---------|
| 0                   | 8    | `tail`: producer index |
| 8                   | 56   | padding (unused) |
| 64                  | 8    | `head`: consumer index |
| 72                  | 56   | padding (unused) |
| 128                 | `entries * entry_size` | entries |

The SQ begins at byte 0 of the ring mapping (entries of 32 bytes), the CQ at
byte `cq_offset` (entries of 16 bytes). With the v3.2.0 geometry:

| queue | header at | entries at | entries × size |
|-------|-----------|------------|----------------|
| SQ    | 0         | 128        | 64 × 32 |
| CQ    | 2176      | 2304       | 128 × 16 |

### 5.2 Protocol

Indices are free-running `u64` counters starting at 0; they are never reduced
modulo the queue size. Entry `n` lives in slot `n & (entries - 1)`. A queue
holds `tail - head` entries (wrapping subtraction), never more than
`entries`.

* **Producer** (client on the SQ, kernel on the CQ): keep your own copy of
  `tail`. Check that `tail - head < entries` (read `head` with an *acquire*
  load), write the entry at slot `tail & (entries - 1)`, then publish
  `tail + 1` with a *release* store.
* **Consumer** (kernel on the SQ, client on the CQ): keep your own copy of
  `head`. Read `tail` with an *acquire* load; while `head != tail`, read the
  entry at slot `head & (entries - 1)`, then publish `head + 1` with a
  *release* store.
* Each side only ever stores its own index and never trusts the other's: the
  kernel treats an SQ whose `tail - head` exceeds `entries` as corrupt and
  stops serving the lane for good. A client should do the same with the CQ.
* The kernel takes a submission only while the CQ has room for every
  completion it may still owe: a client that stops reaping the CQ stalls its
  own sends (and, on a raw lane, its receives), never the kernel.
* All loads and stores of ring memory should be 64-bit atomic (or at least
  single, naturally aligned 64-bit accesses).

### 5.3 Submission entry (SQE, 32 bytes)

| offset | size | field       | meaning |
|--------|------|-------------|---------|
| 0      | 2    | `opcode`    | 1 `OP_SEND`, 2 `OP_RECYCLE` |
| 2      | 2    | `flags`     | stream lane `OP_SEND`: the frame kind; otherwise 0 |
| 4      | 4    | `len`       | `OP_SEND`: bytes in the transmit slot |
| 8      | 8    | `user_data` | returned in the completion; **bit 63 must be clear** |
| 16     | 8    | `addr`      | slot index (`TX` slot for `OP_SEND`, `RX` slot for `OP_RECYCLE`) |
| 24     | 8    | `arg`       | 0 |

### 5.4 Completion entry (CQE, 16 bytes)

| offset | size | field       | meaning |
|--------|------|-------------|---------|
| 0      | 8    | `user_data` | the submission's `user_data`, or a receive tag (bit 63 set) |
| 8      | 8    | `result`    | `i64`: ≥ 0 success, < 0 `-errno` |

A completion with **bit 63** of `user_data` set announces a received frame:

| bits of `user_data` | meaning |
|---------------------|---------|
| 63                  | 1 (receive) |
| 16..23              | frame kind (stream lanes; 0 on raw lanes) |
| 0..15               | `RX` slot index |

and `result` is the length in bytes (section 6).

### 5.5 Operations

**`OP_SEND`** (`addr` = `TX` slot, `len` = bytes). The kernel copies the slot
once, judges exactly the copied bytes with the policy and the filter, and
only then hands them to the device, so the client may reuse the slot as soon
as the kernel has read it. The completion is the earliest point where that
is guaranteed: reuse a `TX` slot only after reaping its completion.
`result` ≥ 0 is the frame's sequence number on this lane (increasing). Errors:

| result      | cause |
|-------------|-------|
| `-EINVAL`   | bad slot, bad `flags`/`arg`, `user_data` bit 63 set, a frame that is too short or malformed (raw), a source MAC that is not the NIC's (raw) |
| `-EMSGSIZE` | larger than the lane allows |
| `-EPERM`    | dropped by the blackhole or the filter (audited), or a frame kind the mesh does not carry (raw) |
| `-EAGAIN`   | the device's transmit queue is full, or (stream) the session handshake has not finished; submit again later |

**`OP_RECYCLE`** (`addr` = `RX` slot) gives a receive slot back after the
client has read it. It completes only on error (`-EINVAL`: slot out of range).

Unknown opcodes complete with `-EINVAL`. Every submission is validated on its
own: one bad entry never stops the rest of the batch.

## 6. Frames

### 6.1 Stream lanes (PCM1)

* **Send**: write the payload (at most **1424** bytes) at the start of a `TX`
  slot and submit `OP_SEND` with `flags` = kind 1..=0x7F (`1` video, `2`
  input, `3` audio, `4` data; 0 and ≥ 0x80 are `-EINVAL`). The kernel builds
  the Ethernet/IPv4/UDP headers (from the NIC's address and `local_port` to
  `remote_ip:remote_port`), the PCM1 header and its tag, and encrypts if the
  session is keyed.
* **Receive**: a receive completion names a slot whose Ethernet frame starts
  at byte **16** of the slot, the PCM1 header at byte **58** and the payload
  (already verified, and decrypted in place) at byte **90**; `result` is the
  payload length and bits 16..23 its kind. Only UDP frames to the NIC's
  address and `local_port`, from `remote_ip:remote_port`, that pass every
  check reach the lane.

The PCM1 header (32 bytes) that precedes the payload, for reference:

| offset | size | field | meaning |
|--------|------|-------|---------|
| 0  | 4 | magic    | `PCM1` |
| 4  | 1 | kind     | as above; `0x80` `HELLO` / `0x81` `ACCEPT` are the handshake (never delivered) |
| 5  | 1 | flags    | bit 0 encrypted, bit 1 keyed tag |
| 6  | 2 | reserved | 0 |
| 8  | 4 | stream   | the sender's stream id |
| 12 | 4 | len      | payload bytes |
| 16 | 8 | seq      | sender's sequence number, strictly increasing |
| 24 | 8 | tsc      | sender's monotonic timestamp |

A 16-byte tag follows the payload.

### 6.2 Raw lanes (Ethernet II)

* **Send**: write a complete Ethernet II frame (destination MAC, source MAC,
  EtherType, payload; no preamble, no FCS) of **14..=1514** bytes at the start
  of a `TX` slot and submit `OP_SEND` with `flags` 0 and `arg` 0. Frames
  shorter than 60 bytes may be zero-padded to 60 by the driver (the RTL8125
  driver does; VirtIO-Net sends them as given). The kernel requires:
  * source MAC = the NIC's MAC (`NIC_INFO`), else `-EINVAL`;
  * EtherType **0x0806 ARP** (Ethernet/IPv4, at least 28 bytes of ARP), or
    **0x0800 IPv4** with version 4, a header length ≥ 20, a total length
    that fits the frame, **no fragmentation** (MF clear, offset 0), and
    protocol **TCP** (6), **UDP** (17) or **ICMP** (1) with a complete
    L4 header. Malformed: `-EINVAL`. Any other EtherType (IPv6 included),
    fragment or IP protocol: `-EPERM`;
  * the outbound policy and filter must allow it (else `-EPERM`).

  The kernel does not compute checksums, answer ARP or route: the client's
  stack does all of that.
* **Receive**: a frame is copied into a free `RX` slot of the lane, starting
  at byte **16** of the slot; `result` is the frame length (14..=1514, no FCS),
  the kind bits are 0. Delivered are frames that
  * are addressed to the NIC's MAC, or broadcast, or multicast,
  * are ARP or IPv4 as described for sending (anything else is dropped and
    counted),
  * are not claimed by the NIC's PCM1 stream lane (6.3), and
  * pass the inbound policy and filter.

  The lane owns 64 slots. A slot stays the client's until it is given back
  with `OP_RECYCLE`; when every slot is held, new frames are dropped.

### 6.3 A stream lane and a raw lane on one NIC

A received frame that is UDP to the NIC's current address and the receiving
stream lane's `local_port`, from that lane's `remote_ip:remote_port`, belongs
to the stream lane (and is dropped if it fails the stream's checks). Every
other frame goes to the raw lane, if any.

## 7. Readiness and waiting

`poll`/`epoll`/`select` on a lane descriptor report

* `POLLIN` while the CQ holds completions,
* `POLLOUT` while the SQ has free entries.

The kernel wakes pollers each time its data plane completes entries for a
lane. `read`/`write` on a lane descriptor are not supported.

## 8. Lifetime

* Closing the last descriptor that refers to a lane closes it: queued and
  in-flight frames are dropped, held `RX` slots are released, a raw lane's
  NIC gets its previous address back. Mappings keep their memory until
  unmapped.
* Lanes are per process (`fork` shares the open description, like any
  descriptor). A process holds at most 16 lanes.
* If the process's Net capability is revoked, all its lanes close: nothing
  serves their rings any more and `SET_IPV4` answers `EACCES`. Close the
  descriptors.

## 9. Example: a raw-lane client

```text
fd   = open("/dev/aetherion-net", O_RDWR)
ioctl(fd, NIC_INFO, {nic = 0})                 -> mac, link, mtu
open = {nic = 0, receive = 1, mode = 1}        (every other byte 0)
lane = ioctl(fd, OPEN, &open)
ioctl(lane, INFO, &info)
ring = mmap(0, info.ring_bytes, RW, MAP_SHARED, lane, 0)
tx   = mmap(0, info.tx_bytes,   RW, MAP_SHARED, lane, 1 << 32)
rx   = mmap(0, info.rx_bytes,   R,  MAP_SHARED, lane, 2 << 32)

send(frame):
    slot = a free TX slot; copy frame to tx + slot * 2048
    write SQE {opcode 1, flags 0, len, user_data, addr = slot, arg 0}
    at ring + 128 + (sq_tail & 63) * 32; store-release sq_tail + 1 at ring + 0
    ioctl(lane, ENTER)
poll(lane, POLLIN):
    while cq_head != load-acquire(ring + cq_offset):
        cqe = ring + cq_offset + 128 + (cq_head & 127) * 16
        if cqe.user_data bit 63: frame = rx + (slot * 2048) + 16, cqe.result bytes
                                 ... then submit OP_RECYCLE {addr = slot}
        else: the send with that user_data finished (result = seq or -errno)
        store-release cq_head + 1 at ring + cq_offset + 64

DHCP lease obtained -> ioctl(lane, SET_IPV4, {addr, gw_mac})
```

## Appendix A. Filter extension events

The kernel passes each judged frame to its filter extensions (WebAssembly
modules loaded by the kernel, not by Ring 3) as an event record. It is listed
here so that a filter written for raw lanes knows what it sees:

| offset | size | field |
|--------|------|-------|
| 0  | 1 | `0x45` IPv4 frame, `0x06` ARP frame |
| 1  | 1 | 1 inbound, 0 outbound |
| 2  | 2 | remote port (BE) |
| 4  | 4 | remote IPv4 address |
| 8  | 2 | local port (BE) |
| 10 | 1 | IP protocol (0 for ARP) |
| 11 | 1 | PCM1 kind (0 on raw lanes) |
| 12 | 4 | L4 payload length (`u32`) |
| 16 | ≤ 240 | the first bytes of the L4 payload |

A frame a filter drops is audited with rule id `u64::MAX`; a frame the kernel
refuses for its kind (section 6.2) with rule id 0.
