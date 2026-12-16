//! `/dev/kmsg` and `syslog(2)`: the kernel's record log, read-only, for
//! processes holding READ on `Object::KernelLog` (capability kind 13;
//! writers get it at spawn, readers do not).
//!
//! * **`/dev/kmsg`** (char 1:11): Linux's record format, one record per
//!   `read`: `PRIORITY,SEQ,USEC,-;TEXT\n` (text bytes outside printable
//!   ASCII escaped as `\xNN`). A new description starts at the oldest record
//!   kept; a buffer too small for the record is `EINVAL`; a description
//!   whose next record was dropped meanwhile gets `EPIPE` once and moves to
//!   the oldest one; at the end, `EAGAIN` with `O_NONBLOCK`, otherwise the
//!   read waits for the next record. `lseek(0, SEEK_SET | SEEK_DATA)` goes
//!   to the oldest record, `lseek(0, SEEK_END)` past the newest; any other
//!   seek is `EINVAL`. Writes are `EPERM`: Ring 3 adds no kernel records.
//!   `poll`/`epoll` report readable while a record waits (and `POLLERR` once
//!   records were dropped under the reader).
//! * **`syslog`** (103): `READ_ALL` (3) copies the newest records that fit,
//!   oldest first, as `<PRIORITY>[SECONDS.MICROS] TEXT\n` (what `dmesg`
//!   prints); `SIZE_BUFFER` (10) is the log's size, `SIZE_UNREAD` (9) what a
//!   `READ_ALL` would copy; `CLOSE` / `OPEN` (0, 1) do nothing. Every other
//!   action (the destructive `READ`, `CLEAR`, console levels) is `EPERM`.
//!   Without the capability: `EPERM` (Linux's `dmesg_restrict`).
//!
//! New records arrive without the personality hearing of them, so a
//! blocked reader or poller looks again every [`POLL_NS`].

use alloc::vec::Vec;
use core::fmt::Write;

use cherub_cap::Rights;
use ophanim_agent::Object;

use crate::errno::*;
use crate::files::ev;
use crate::linux::{Host, Id, Linux, Obj, Ret, SysResult};
use crate::mm::UserSpace;

/// How often a blocked reader or poller of `/dev/kmsg` looks again.
pub const POLL_NS: u64 = 100_000_000;
/// The longest record text the kernel keeps.
pub const TEXT_MAX: usize = 1000;
/// The kernel log's size (`SYSLOG_ACTION_SIZE_BUFFER`).
pub const LOG_BYTES: usize = 128 << 10;

/// What the kernel's record log holds at a sequence number.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KlogRead {
    /// Record `seq`: syslog level (0..=7), timestamp in microseconds since
    /// boot, text length (the text is in the caller's buffer).
    Record { seq: u64, level: u8, usec: u64, len: usize },
    /// Dropped; the oldest kept record is `first`.
    Gone { first: u64 },
    /// Not written yet.
    End,
}

mod action {
    pub const CLOSE: u64 = 0;
    pub const OPEN: u64 = 1;
    pub const READ_ALL: u64 = 3;
    pub const SIZE_UNREAD: u64 = 9;
    pub const SIZE_BUFFER: u64 = 10;
}

/// Linux's `/dev/kmsg` line: `PRI,SEQ,USEC,-;TEXT\n`.
fn kmsg_line(seq: u64, level: u8, usec: u64, text: &[u8]) -> Vec<u8> {
    let mut s = alloc::string::String::new();
    let _ = write!(s, "{level},{seq},{usec},-;");
    for &b in text {
        if (0x20..0x7f).contains(&b) && b != b'\\' {
            s.push(b as char);
        } else {
            let _ = write!(s, "\\x{b:02x}");
        }
    }
    s.push('\n');
    s.into_bytes()
}

/// `dmesg`'s line: `<PRI>[    S.UUUUUU] TEXT\n`.
fn syslog_line(level: u8, usec: u64, text: &[u8]) -> Vec<u8> {
    let mut s = alloc::string::String::new();
    let _ = write!(s, "<{level}>[{:5}.{:06}] ", usec / 1_000_000, usec % 1_000_000);
    let mut v = s.into_bytes();
    v.extend(text.iter().map(|&b| if b == b'\n' || b.is_ascii_control() { b'?' } else { b }));
    v.push(b'\n');
    v
}

impl<S: UserSpace> Linux<S> {
    /// Does `pid` hold READ on its kernel-log capability?
    fn may_read_klog<H: Host<Space = S>>(&self, host: &mut H, pid: Id) -> bool {
        let Some(p) = self.procs.get(&pid) else { return false };
        let (agent, Some(cap)) = (p.agent, p.klog) else { return false };
        host.registry(|r| matches!(r.lookup(agent, cap, Rights::READ), Ok(Object::KernelLog(_))))
    }

    /// Open `/dev/kmsg`: at the oldest record (the description's offset is
    /// its next sequence number).
    pub(crate) fn open_kmsg<H: Host<Space = S>>(&mut self, host: &mut H, pid: Id) -> Result<(Obj, u64), Errno> {
        if !self.may_read_klog(host, pid) {
            return Err(EACCES);
        }
        self.klog = host.klog_bounds();
        Ok((Obj::Kmsg, self.klog.0))
    }

    /// `read` of `/dev/kmsg` description `id`: one record.
    pub(crate) fn kmsg_read<H: Host<Space = S>>(
        &mut self,
        host: &mut H,
        tid: Id,
        id: u64,
        iov: &[(u64, usize)],
        nonblock: bool,
    ) -> Result<Option<usize>, Errno> {
        let seq = self.files.get(&id).ok_or(EBADF)?.off;
        let mut text = [0u8; TEXT_MAX];
        match host.klog_read(seq, &mut text) {
            KlogRead::Gone { first } => {
                // Records were dropped under this reader: say so once.
                self.files.get_mut(&id).ok_or(EBADF)?.off = first;
                Err(EPIPE)
            }
            KlogRead::End => {
                if nonblock {
                    return Err(EAGAIN);
                }
                self.block_until = Some(self.now.saturating_add(POLL_NS));
                Ok(None)
            }
            KlogRead::Record { seq, level, usec, len } => {
                let line = kmsg_line(seq, level, usec, &text[..len.min(TEXT_MAX)]);
                let room = iov.iter().fold(0usize, |a, v| a.saturating_add(v.1));
                if room < line.len() {
                    return Err(EINVAL);
                }
                let n = self.scatter(tid, iov, &line)?;
                if n != line.len() {
                    return Err(EFAULT);
                }
                self.files.get_mut(&id).ok_or(EBADF)?.off = seq + 1;
                Ok(Some(n))
            }
        }
    }

    /// `lseek` of `/dev/kmsg`.
    pub(crate) fn kmsg_seek<H: Host<Space = S>>(
        &mut self,
        host: &mut H,
        pid: Id,
        fd: i32,
        off: i64,
        whence: u32,
    ) -> Result<i64, Errno> {
        if off != 0 {
            return Err(EINVAL);
        }
        let (first, next) = host.klog_bounds();
        let to = match whence {
            0 | 3 => first, // SEEK_SET, SEEK_DATA
            2 => next,      // SEEK_END
            _ => return Err(EINVAL),
        };
        self.file_mut(pid, fd)?.off = to;
        Ok(0)
    }

    /// Readiness of a `/dev/kmsg` description at sequence `seq` (from the
    /// bounds the last system call saw).
    pub(crate) fn kmsg_readiness(&self, seq: u64) -> u32 {
        let (first, next) = self.klog;
        if seq < first {
            ev::IN | ev::ERR
        } else if seq < next {
            ev::IN
        } else {
            0
        }
    }

    /// `syslog(action, buf, len)`.
    pub(crate) fn sys_syslog<H: Host<Space = S>>(&mut self, host: &mut H, tid: Id, pid: Id, a: [u64; 6]) -> SysResult {
        let (act, buf, len) = (a[0], a[1], a[2] as i64);
        if act > 10 {
            return Err(EINVAL);
        }
        if !self.may_read_klog(host, pid) {
            return Err(EPERM);
        }
        match act {
            action::CLOSE | action::OPEN => Ok(Ret::Val(0)),
            action::SIZE_BUFFER => Ok(Ret::Val(LOG_BYTES as i64)),
            action::READ_ALL | action::SIZE_UNREAD => {
                if act == action::READ_ALL && (buf == 0 || len < 0) {
                    return Err(EINVAL);
                }
                let room = if act == action::READ_ALL { len as usize } else { usize::MAX };
                // Newest first until the buffer is full, then oldest first.
                let (first, next) = host.klog_bounds();
                let mut lines: Vec<Vec<u8>> = Vec::new();
                let mut total = 0usize;
                let mut text = [0u8; TEXT_MAX];
                let mut seq = next;
                while seq > first {
                    seq -= 1;
                    let KlogRead::Record { level, usec, len, .. } = host.klog_read(seq, &mut text) else { break };
                    let line = syslog_line(level, usec, &text[..len.min(TEXT_MAX)]);
                    if total + line.len() > room || total + line.len() > LOG_BYTES * 2 {
                        break;
                    }
                    total += line.len();
                    lines.push(line);
                }
                if act == action::SIZE_UNREAD {
                    return Ok(Ret::Val(total as i64));
                }
                let out: Vec<u8> = lines.into_iter().rev().flatten().collect();
                if !out.is_empty() {
                    self.mm(tid)?.copy_out(buf, &out)?;
                }
                Ok(Ret::Val(out.len() as i64))
            }
            _ => Err(EPERM),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn record_formats() {
        assert_eq!(kmsg_line(7, 6, 1234, b"usb  hub\\ \x1b ok"), b"6,7,1234,-;usb  hub\\x5c \\x1b ok\n".to_vec());
        assert_eq!(syslog_line(6, 3_000_042, b"nvme"), b"<6>[    3.000042] nvme\n".to_vec());
    }
}
