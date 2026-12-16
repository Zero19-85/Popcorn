# `/dev/aetherion-inet` — Ring-3 ABI

Status: new in Aetherion v4.2.0. This document is the whole interface: a
network provider can be written from it alone, without reading or linking
any Aetherion crate.

Aetherion serves `AF_INET` on `127.0.0.0/8` itself (TCP and UDP between
processes, in the Linux personality). Every other IPv4 destination is
carried by **one registered Ring-3 process, the network provider**: a
user-space TCP/IP stack, typically on a raw lane of `/dev/aetherion-net`
(`docs/abi/aetherion-net.md`). Programs keep the standard socket calls
(`socket`, `connect`, `send`, `recv`, `poll`, `epoll`, ...). The kernel
copies their bytes into per-socket shared rings and tells the provider. The
provider tells the kernel when connections come up, data arrives or a
connection ends.

## 1. Conventions

* Integers are **little-endian** unless a field says *BE* (network byte
  order). Sizes and offsets are in bytes.
* A failing system call returns `-1` with `errno` set (raw syscall:
  `-errno`).
* Fields marked *zero* are zero on output and ignored on input.

errno values used here (x86-64 Linux numbering):

| name           | value | name           | value |
|----------------|-------|----------------|-------|
| `ENOENT`       | 2     | `EMSGSIZE`     | 90    |
| `EIO`          | 5     | `ENOBUFS`      | 105   |
| `EBADF`        | 9     | `EISCONN`      | 106   |
| `EAGAIN`       | 11    | `ENOTCONN`     | 107   |
| `EACCES`       | 13    | `ECONNRESET`   | 104   |
| `EBUSY`        | 16    | `ECONNREFUSED` | 111   |
| `EINVAL`       | 22    | `ENETUNREACH`  | 101   |
| `EPIPE`        | 32    | `EINPROGRESS`  | 115   |
| `ESPIPE`       | 29    | `EALREADY`     | 114   |

## 2. Who may do what

* **Registering.** Opening `/dev/aetherion-inet` (character device, misc
  10:244) needs EXECUTE on the opener's `INET_PROVIDER` capability (kind 12
  of `PR_AETHERION_CAPS`, `docs/abi/aetherion-bus.md` section 2; processes
  that may write the volume get it, readers do not), else `EACCES`. The
  open description that succeeds **is** the provider. Only one exists at a
  time: another open, by anyone, is `EBUSY`. Its last close unregisters it
  (section 6).
* **Leaving loopback.** `connect`, `sendto`, `sendmsg` and `sendmmsg` to an
  address outside `127.0.0.0/8` fail with `ENETUNREACH` while no provider is
  registered, as before any provider existed (checked first). With one, they
  need WRITE on the caller's `NET` capability (kind 8; writers have it,
  readers have READ only), else `EACCES`.
* **The provider's own sockets** reach loopback like every other process's,
  and never the provider (`ENETUNREACH`): it speaks to the network through
  its own lane.
* `0.0.0.0` as a destination means `127.0.0.1`. `bind` accepts `0.0.0.0`
  and `127/8` only (`EADDRNOTAVAIL` otherwise): the local end of a carried
  connection is whatever the provider reports.

## 3. The device

| call | what it does |
|------|--------------|
| `read(fd, buf, n)` | whole **events** (32 bytes each, `n >= 32`, else `EINVAL`), oldest first, as many as fit. Blocks while there are none (`EAGAIN` with `O_NONBLOCK`). |
| `write(fd, buf, n)` | **commands** (32 bytes each; `n` a non-zero multiple of 32 in one buffer, else `EINVAL`). Every record is checked before any is applied: an unknown op or a bad field is `EINVAL`, an unknown socket `ENOENT`, and then nothing happened. Returns `n`. |
| `mmap(NULL, len, PROT_READ\|PROT_WRITE, MAP_SHARED, fd, n << 20)` | socket `n`'s **region** (section 5); `len` at most 33 pages. Never executable (`EACCES`); `MAP_PRIVATE` is `EINVAL`; a socket without a region is `ENOENT`. |
| `poll` / `epoll` | readable while events are queued; always writable. |
| `ioctl(fd, FIONREAD, &int)` | bytes of queued events. |
| `fstat` | a character device 10:244. |

`lseek`, `pread` and `pwrite` are `ESPIPE`. The descriptor cannot be
checkpointed.

## 4. Records

### 4.1 Events (kernel → provider)

| off | size | field | meaning |
|-----|------|-------|---------|
| 0   | 4    | `op`   | see below |
| 4   | 4    | `sock` | the socket's number `n` (1 or more; reused only after `RELEASE`) |
| 8   | 4    | `pid`  | `CONNECT`, `OPEN`: the process; else 0 |
| 12  | 2    | `type` | 1 = stream (TCP), 2 = datagram (UDP) |
| 14  | 2    | `how`  | `SHUTDOWN`: 0 read, 1 write, 2 both; else 0 |
| 16  | 4    | `addr` | *BE*. `CONNECT`: the destination. `OPEN`: the socket's bound address (`0.0.0.0` or `127.x`), 0 if unbound |
| 20  | 2    | `port` | *BE*. `CONNECT`: the destination port. `OPEN`: the bound port (the provider may use it as the source port), 0 if unbound |
| 22  | 10   | —      | *zero* |

| op | name | sent when |
|----|------|-----------|
| 1  | `CONNECT`  | a stream socket connects to `addr:port`. Its region exists; answer with `CONNECTED`. |
| 2  | `OPEN`     | a datagram socket first sends or connects beyond loopback. Its region exists. |
| 3  | `TX`       | the socket's transmit ring has new bytes / datagrams. |
| 4  | `RX_ROOM`  | the socket consumed from its receive ring. |
| 5  | `SHUTDOWN` | the program called `shutdown(how)`. For `how` 1 or 2, send a FIN once the transmit ring is drained. |
| 6  | `CLOSE`    | the socket's last descriptor closed. Drain its transmit ring, end the connection, then `RELEASE` it. |

`TX` and `RX_ROOM` are coalesced: at most one of each per socket is queued,
until the provider reads it. Always look at the ring indices, not at how
many events arrived.

### 4.2 Commands (provider → kernel)

| off | size | field | meaning |
|-----|------|-------|---------|
| 0   | 4    | `op`   | see below |
| 4   | 4    | `sock` | the socket's number |
| 8   | 4    | `err`  | `CONNECTED`: 0, or the errno to refuse with (1..=4095). `RESET`: the errno (1..=4095). Else ignored |
| 12  | 4    | `addr` | *BE*. `CONNECTED` with `err` 0: the connection's local address (what `getsockname` reports) |
| 16  | 2    | `port` | *BE*. As `addr`: the local port |
| 18  | 14   | —      | ignored |

| op | name | effect |
|----|------|--------|
| 1  | `CONNECTED` | stream sockets only, once (`EINVAL` again, for a datagram socket or a closed one). `err` 0: the connection is up; `connect` returns 0 (or, after `EINPROGRESS`, the socket polls writable and `SO_ERROR` is 0). `err` non-zero: refused; the region is freed at once and the program sees `err` (`connect` fails, or `SO_ERROR`). |
| 2  | `WAKE` | the provider moved ring indices (took bytes out of the transmit ring, put bytes into the receive ring): blocked readers, writers and pollers look again. |
| 3  | `EOF` | the remote end shut its side: once the receive ring is drained, reads return 0. |
| 4  | `RESET` | the connection is gone: the program's next call fails with `err` (then `EPIPE` for writes, end of file for reads). |
| 5  | `RELEASE` | a closed socket is done with (`EINVAL` while it is open). Its number and region go. Do this after `CLOSE`, once nothing more will be sent. |

## 5. The region

Socket `n`'s region is 33 pages (135168 bytes) of shared memory, mapped at
offset `n << 20` of the provider's descriptor:

| off | size | what |
|-----|------|------|
| 0      | 8 | `tx_head`: bytes the kernel put in the transmit ring (kernel writes) |
| 8      | 8 | `tx_tail`: bytes the provider took out of it (provider writes) |
| 16     | 8 | `rx_head`: bytes the provider put in the receive ring (provider writes) |
| 24     | 8 | `rx_tail`: bytes the kernel took out of it (kernel writes) |
| 32     | 4064 | *zero* |
| 4096   | 65536 | transmit ring (program → network) |
| 69632  | 65536 | receive ring (network → program) |

The indices are free-running 64-bit byte counts. Byte `i` of a ring is at
`ring + i mod 65536`. `head - tail` is what a ring holds (0..=65536).
Publish data before you publish the index that covers it (a release store
of the index). The kernel keeps its own copies of the indices it owns and
reads only the other side's from the region. A provider that moves its
index so that a ring would hold more than 65536 bytes breaks the socket: the
program gets `EIO`, then `EPIPE` for writes.

**Streams** carry plain bytes in order.

**Datagrams** are records. Each is an 8-byte header and the payload, padded
with zeros to a multiple of 8:

| off | size | field |
|-----|------|-------|
| 0   | 2    | payload length (0..=65507) |
| 2   | 2    | *BE* port: transmit ring = the destination; receive ring = the source |
| 4   | 4    | *BE* address: likewise |
| 8   | len  | payload |

The kernel writes a whole record or none. A datagram socket connected to an
address receives only records whose source is that address: the kernel
skips any other.

## 6. Lifetimes and failure

* A stream socket's region exists from `CONNECT` until `RELEASE` (or until
  a refusing `CONNECTED`). A datagram socket's region exists from `OPEN`
  until `RELEASE`.
* **The provider goes away** (its last descriptor closes, or it dies):
  every carried connection is cut. Connected streams fail with
  `ECONNRESET`, connecting ones with `ENETUNREACH`. Datagram sockets lose
  their region (the next send opens one with the next provider). Every
  region and queued event is dropped. Destinations beyond loopback are
  `ENETUNREACH` until a provider registers again.
* There is no listening or accepting beyond loopback: `listen` binds a
  loopback port only.
* At most 128 sockets have regions at once (open, or closed and not yet
  released). Beyond that, `connect` / `sendto` fail with `ENOBUFS`.

## 7. What a program sees

A program's sockets behave as on Linux, with these differences:

* `connect` (blocking) returns when the provider answers `CONNECTED`. A
  non-blocking one returns `EINPROGRESS`, then `EALREADY` until the answer
  arrives. A connected socket polls writable, and a second `connect` then
  returns 0 once (`EISCONN` after that). A refused one polls `POLLERR` and
  reports the error in `SO_ERROR`.
* `getsockname` reports the local end the provider gave in `CONNECTED`.
  `getpeername` reports the destination.
* `send` on a stream copies at most what fits in the transmit ring. It
  blocks (or `EAGAIN`) while the ring is full or the socket is not
  connected yet. A datagram of up to 65507 bytes waits for room for its
  whole record.
* `recv` reads the receive ring. `FIONREAD` counts it (plus any loopback
  datagrams queued for the same socket).
* Socket options are kept and reported as for loopback sockets; the
  provider is not told about them.
