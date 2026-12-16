//! `nt-test kmsg [ro]`: the kernel's record log from Ring 3, as `dmesg`
//! reads it.
//!
//! * `/dev/kmsg` opened `O_NONBLOCK` reads the boot's records from the
//!   oldest kept one, one Linux record per `read`
//!   (`PRIORITY,SEQ,USEC,-;TEXT`), sequence numbers one apart, timestamps
//!   never going back, then `EAGAIN`; the xHCI, NVMe and NIC attach lines
//!   are among them; a write is refused (`EPERM`).
//! * `syslog(SIZE_BUFFER)` is 128 KiB and `syslog(READ_ALL)` gives the
//!   same lines as `<6>[S.UUUUUU] TEXT`.
//! * `ro` (a process that may only read the volume, so it has no kernel-log
//!   capability): `EACCES` for `/dev/kmsg`, `EPERM` for `syslog`.

use std::fs::OpenOptions;
use std::io::{ErrorKind, Read, Write};
use std::os::unix::fs::OpenOptionsExt;

use crate::R;
use crate::sys;

const O_NONBLOCK: i32 = 0o4000;
const EACCES: i32 = 13;
const EPIPE: i32 = 32;
const EPERM_SYS: sys::Errno = 1;

fn fail<E: std::fmt::Debug>(what: &str) -> impl Fn(E) {
    move |e| println!("nt-test: FAIL {what}: {e:?}")
}

/// `(priority, seq, usec, text)` of a `/dev/kmsg` record.
fn parse(rec: &str) -> Option<(u32, u64, u64, &str)> {
    let (head, text) = rec.strip_suffix('\n')?.split_once(';')?;
    let mut f = head.split(',');
    let pri = f.next()?.parse().ok()?;
    let seq = f.next()?.parse().ok()?;
    let usec = f.next()?.parse().ok()?;
    (f.next()? == "-").then_some((pri, seq, usec, text))
}

pub fn run(ro: bool) -> R {
    let open = || OpenOptions::new().read(true).custom_flags(O_NONBLOCK).open("/dev/kmsg");
    if ro {
        let r = open();
        check!(r.as_ref().err().and_then(std::io::Error::raw_os_error) == Some(EACCES), "/dev/kmsg as a reader: {r:?}");
        let mut b = [0u8; 64];
        check!(sys::syslog(10, &mut b).err() == Some(EPERM_SYS), "syslog SIZE_BUFFER as a reader");
        check!(sys::syslog(3, &mut b).err() == Some(EPERM_SYS), "syslog READ_ALL as a reader");
        println!("nt-test: kmsg ro: /dev/kmsg EACCES, syslog EPERM without the kernel-log capability");
        return Ok(());
    }
    let mut f = open().map_err(fail("open /dev/kmsg"))?;
    let mut buf = vec![0u8; 2048];
    let mut records = Vec::new();
    let mut last: Option<(u64, u64)> = None;
    loop {
        match f.read(&mut buf) {
            Ok(n) => {
                let rec = String::from_utf8_lossy(&buf[..n]).into_owned();
                let Some((pri, seq, usec, text)) = parse(&rec) else {
                    println!("nt-test: FAIL not a /dev/kmsg record: {rec:?}");
                    return Err(());
                };
                check!(pri <= 7, "priority {pri}");
                if let Some((s, u)) = last {
                    check!(seq == s + 1, "sequence {s} then {seq}");
                    check!(usec >= u, "time went back: {u} then {usec} at {seq}");
                }
                last = Some((seq, usec));
                records.push(text.to_string());
            }
            Err(e) if e.kind() == ErrorKind::WouldBlock => break,
            Err(e) if e.raw_os_error() == Some(EPIPE) => {
                // Records dropped while reading: go on from the oldest.
                last = None;
            }
            Err(e) => {
                println!("nt-test: FAIL read /dev/kmsg: {e}");
                return Err(());
            }
        }
    }
    let (first, _) = last.ok_or(()).map_err(|()| println!("nt-test: FAIL no records"))?;
    let has = |what: &str| records.iter().any(|r| r.contains(what));
    check!(
        has("Aetherion Framekernel: Ring 0 Online") || first > 0,
        "the banner is missing from a log that never wrapped"
    );
    check!(has("xHCI"), "no xHCI attach line");
    check!(has("nvme        "), "no NVMe attach line");
    check!(has("virtio-net"), "no NIC attach line");
    check!(!records.iter().any(|r| r.contains('\x1b')), "a colour escape left in a record");
    let w = OpenOptions::new().write(true).open("/dev/kmsg").map_err(fail("open /dev/kmsg for writing"))?;
    let wr = (&w).write(b"<6>forged\n");
    check!(wr.as_ref().err().and_then(std::io::Error::raw_os_error) == Some(1), "a write: {wr:?}");
    // syslog: the same text, dmesg's format.
    let mut b = [0u8; 8];
    check!(sys::syslog(10, &mut b) == Ok(128 << 10), "SIZE_BUFFER");
    let mut all = vec![0u8; 256 << 10];
    let n = sys::syslog(3, &mut all).map_err(fail("syslog READ_ALL"))? as usize;
    let text = String::from_utf8_lossy(&all[..n]);
    check!(text.lines().all(|l| l.starts_with('<') && l.contains("] ")), "READ_ALL format");
    check!(text.contains("xHCI") && text.contains("virtio-net"), "READ_ALL lacks the attach lines");
    println!(
        "nt-test: kmsg: {} records read from /dev/kmsg in order (xHCI, NVMe and NIC attach lines among them), EAGAIN at the end, writes EPERM; syslog READ_ALL {} bytes",
        records.len(),
        n
    );
    Ok(())
}
