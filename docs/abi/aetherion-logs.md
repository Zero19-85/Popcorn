# `/dev/aetherion-logs` — Ring-3 ABI

Status: new in Aetherion v4.1.0. This document is the whole interface: a
client can be written from it alone, without reading or linking any Aetherion
crate.

`/dev/aetherion-logs` gives Ring 3 the **record files** of the boot stick's
log partition: fixed-size files that were created on the host when the stick
was made. A program reads and overwrites them in place. It can never create,
grow, shrink, rename or delete one, and it never sees a block address.

## 1. Where the files come from

The USB image is built on the host (`cargo xtask usb-image --logs`, or any
other tool that produces the same layout):

* The **GPT partition named exactly `SOVLOGS`** (UTF-16 name), of the
  Microsoft basic data type `EBD0A0A2-B9E5-4433-87C0-68B6B72699C7`.
* It holds a **FAT32** volume. FAT32 is judged by the specification's rule
  (at least 65525 clusters). Its bytes per sector must equal the stick's
  block size, and the copies of the FAT must agree.
* The served files are the **preallocated regular files of its root
  directory** (8.3 or long names, printable ASCII, no `/`). Each must have:
  * a nonzero size that is a multiple of the block size;
  * a cluster chain of exactly the length its size needs, ending in an
    end-of-chain mark.

  Other entries are skipped. A cluster that two files share refuses the
  whole volume.

`xtask --logs` makes a 40 MiB partition with 512-byte clusters. It holds
`RECORD00.LOG` .. `RECORD07.LOG`, 256 KiB each and zero-filled.

The files are served only from the **boot disk**: the USB disk whose GPT
disk GUID *and* boot-partition GUID are the ones the bootloader reported. If
two disks match (a cloned stick), neither is the boot disk, and nothing is
served or written. The kernel builds one write window from the files' extents
(disk LBAs), and checks that every extent lies:

* inside the partition's data area;
* inside the GPT's usable range;
* outside the boot partition (the ESP).

The USB driver refuses a write to any block outside that window before it
sends a command. The GPT, the ESP, the FAT32 boot sector, FSInfo, FATs and
directories, every other partition and every other USB disk are never
written. Nor is any NVMe drive: it is never part of this path. The stick
therefore stays readable by any FAT driver, with its files' names, sizes and
chains exactly as the host wrote them.

Without a boot disk, a `SOVLOGS` partition or a usable record file,
`/dev/aetherion-logs` does not exist (`ENOENT`) and `/dev` does not list it.

## 2. Authority

Access is decided by the process's `Object::Logs` capability (kind 11 in
`PR_AETHERION_CAPS` `LIST`; see `aetherion-bus.md`). It is checked again on
every read and write, not only at open:

| operation               | rights needed  |
|-------------------------|----------------|
| open read-only, read    | READ           |
| open for writing, write | READ \| WRITE  |

A process that may write the volume gets READ | WRITE; any other process gets
READ only. A forked child gets at most its parent's rights, narrowed by the
parent's child scope. `RESTRICT` can drop WRITE for good. If the capability
was revoked, the next access fails with `EACCES`.

## 3. Files

`/dev/aetherion-logs` is a directory (`stat` reports mode 0755; nothing can
be created in it). Its entries are the record files, in
the partition's directory order. Each file `/dev/aetherion-logs/<name>` is a
regular file of mode 0644 whose size is fixed. `stat`, `fstat` and `lseek`
(including `SEEK_END`) report that size.

| call                                         | result |
|----------------------------------------------|--------|
| `open(name, O_RDONLY)`                       | READ needed |
| `open(name, O_WRONLY / O_RDWR)`              | READ \| WRITE needed, else `EACCES` |
| `open(name, … O_TRUNC)` for writing          | `EPERM` (a record never changes size) |
| `open(other, … O_CREAT)`                     | `EROFS` (files are never created) |
| `open(name, O_CREAT \| O_EXCL)`              | `EEXIST` |
| `open(other)`                                | `ENOENT` |
| `open(name, O_DIRECTORY)`                    | `ENOTDIR` |
| `read` / `pread64` / `readv`                 | up to the size; 0 at or past the end |
| `write` / `pwrite64` / `writev`              | in place; short when it reaches the end, `ENOSPC` when it starts at or past the end |
| `write` with `O_APPEND`                      | starts at the size: `ENOSPC` |
| `ftruncate`, `truncate`                      | `EPERM` (`truncate` of the directory: `EISDIR`) |
| `unlink`, `rename`, `mkdir`, `link` there    | refused, as everywhere in `/dev` |
| `fsync`, `fdatasync`                         | 0 (the write already reached the medium) |
| `mmap`                                       | `ENODEV` |

A write returns only after it has reached the stick:

1. Partial blocks are read first (read-modify-write).
2. Each covered run of the file is written with one SCSI `WRITE(10)` (or
   `WRITE(16)` past 2^32 blocks).
3. `SYNCHRONIZE CACHE(10)` is sent. A stick that does not implement it
   (ILLEGAL REQUEST) counts as synchronized.

One call moves at most 1 MiB; larger requests are short. Writes are not
atomic across blocks: a power cut can leave a record half old, half new.
Keep a sequence number or checksum in your records if that matters.

Record files are not checkpointable (`snap.create` of a process holding one:
`EOPNOTSUPP`). `/proc/<pid>/fd/N` shows `/dev/aetherion-logs/<name>`.

## 4. Errors from the device

| errno    | value | meaning |
|----------|-------|---------|
| `EACCES` | 13    | the capability does not grant the operation |
| `ENODEV` | 19    | the boot stick is gone (pulled; a replugged stick is a new disk and is not served until the next boot) |
| `EROFS`  | 30    | the stick reported write protection (DATA PROTECT) |
| `EPERM`  | 1     | the driver refused a block outside the write window (cannot happen through this file) |
| `EINVAL` | 22    | an internal range check failed |
| `EIO`    | 5     | any other transfer error; after a protocol error the driver gives the disk up, and later calls fail as well |

## 5. Example

Each boot, increment a counter kept in the first block of `RECORD00.LOG`:

```rust
use std::fs::OpenOptions;
use std::os::unix::fs::FileExt;

let f = OpenOptions::new().read(true).write(true).open("/dev/aetherion-logs/RECORD00.LOG")?;
let mut block = [0u8; 512];
f.read_exact_at(&mut block, 0)?;
let line = block.split(|&b| b == b'\n').next().unwrap_or(&[]);
let n = std::str::from_utf8(line).ok()
    .and_then(|l| l.strip_prefix("boot "))
    .and_then(|n| n.parse::<u64>().ok())
    .unwrap_or(0) + 1;
let mut out = [0u8; 512];
let text = format!("boot {n}\n");
out[..text.len()].copy_from_slice(text.as_bytes());
f.write_all_at(&out, 0)?; // on the stick when this returns
```

On the host, the same file is `RECORD00.LOG` on the stick's `SOVLOGS` FAT32
partition. Mount it, or read it with any FAT tool.
