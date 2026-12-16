//! `/dev/kmsg` and `syslog`: the kernel's records in Linux's formats, the
//! capability, dropped records, seeking, blocking and polling.

use super::*;

const O_NONBLOCK: u64 = 0o4000;

impl World {
    fn klog_add(&mut self, text: &str, usec: u64) {
        self.h.klog.1.push((6, usec, text.as_bytes().to_vec()));
    }

    /// Drop the oldest `n` records (the kernel's ring wrapped).
    fn klog_drop(&mut self, n: usize) {
        self.h.klog.1.drain(..n);
        self.h.klog.0 += n as u64;
    }

    fn kmsg_line(&mut self, tid: Id, fd: u64) -> Result<String, i64> {
        let buf = self.scratch(tid, 4096);
        let n = self.call(tid, nr::READ, &[fd, buf, 4096]);
        if n < 0 {
            return Err(n);
        }
        Ok(String::from_utf8(self.peek(tid, buf, n as usize)).unwrap())
    }

    fn kmsg_poll(&mut self, tid: Id, fd: u64) -> u16 {
        let p = self.scratch(tid, 4096);
        let mut b = (fd as i32).to_le_bytes().to_vec();
        b.extend_from_slice(&1u16.to_le_bytes());
        b.extend_from_slice(&[0, 0]);
        self.poke(tid, p, &b);
        assert!(self.call(tid, nr::POLL, &[p, 1, 0]) >= 0);
        u16::from_le_bytes(self.peek(tid, p + 6, 2).try_into().unwrap())
    }
}

#[test]
fn dev_kmsg_reads_the_kernel_records_in_linux_format() {
    let mut w = world();
    w.klog_add("Aetherion Framekernel: Ring 0 Online", 0);
    w.klog_add("usb         xHCI 00:04.0: keyboard on port 1", 1_500_000);
    w.klog_add("nvme\tns1 \x01", 2_000_001);
    let pid = w.start("/bin/prog", &["dmesg"], rw());
    let fd = w.open(pid, "/dev/kmsg", O_NONBLOCK) as u64;
    assert!((fd as i64) >= 0, "open: {}", fd as i64);
    assert_eq!(w.kmsg_line(pid, fd).unwrap(), "6,0,0,-;Aetherion Framekernel: Ring 0 Online\n");
    assert_eq!(w.kmsg_line(pid, fd).unwrap(), "6,1,1500000,-;usb         xHCI 00:04.0: keyboard on port 1\n");
    assert_eq!(w.kmsg_line(pid, fd).unwrap(), "6,2,2000001,-;nvme\\x09ns1 \\x01\n");
    assert_eq!(w.kmsg_line(pid, fd), Err(-EAGAIN));
    assert_eq!(w.kmsg_poll(pid, fd), 0);
    // A new record: readable again.
    w.klog_add("late", 3_000_000);
    assert_eq!(w.kmsg_poll(pid, fd) & 1, 1);
    assert_eq!(w.kmsg_line(pid, fd).unwrap(), "6,3,3000000,-;late\n");
    // A buffer too small for the record: EINVAL, nothing consumed.
    w.klog_add("a record longer than eight bytes", 4);
    let small = w.scratch(pid, 4096);
    assert_eq!(w.call(pid, nr::READ, &[fd, small, 8]), -EINVAL);
    assert_eq!(w.kmsg_line(pid, fd).unwrap(), "6,4,4,-;a record longer than eight bytes\n");
    // Seeking: SEEK_SET / SEEK_DATA to the oldest, SEEK_END past the newest.
    assert_eq!(w.call(pid, nr::LSEEK, &[fd, 0, 0]), 0);
    assert!(w.kmsg_line(pid, fd).unwrap().starts_with("6,0,"));
    assert_eq!(w.call(pid, nr::LSEEK, &[fd, 0, 2]), 0);
    assert_eq!(w.kmsg_line(pid, fd), Err(-EAGAIN));
    assert_eq!(w.call(pid, nr::LSEEK, &[fd, 0, 3]), 0);
    assert!(w.kmsg_line(pid, fd).unwrap().starts_with("6,0,"));
    assert_eq!(w.call(pid, nr::LSEEK, &[fd, 5, 0]), -EINVAL);
    assert_eq!(w.call(pid, nr::LSEEK, &[fd, 0, 1]), -EINVAL);
    // Records dropped under the reader: EPIPE once, then the oldest kept.
    w.klog_drop(3);
    assert_eq!(w.kmsg_poll(pid, fd) & 9, 9, "POLLIN | POLLERR");
    assert_eq!(w.kmsg_line(pid, fd), Err(-EPIPE));
    assert!(w.kmsg_line(pid, fd).unwrap().starts_with("6,3,"));
    // Ring 3 adds no kernel records.
    let wfd = w.open(pid, "/dev/kmsg", O_RDWR) as u64;
    assert!((wfd as i64) >= 0);
    assert_eq!(w.write_str(pid, wfd as i64, b"<6>forged\n"), -EPERM);
    assert_eq!(w.h.klog.1.len(), 2);
    // A blocking read waits and looks again: woken by its deadline.
    let bfd = w.open(pid, "/dev/kmsg", 0) as u64;
    assert_eq!(w.call(pid, nr::LSEEK, &[bfd, 0, 2]), 0);
    let buf = w.scratch(pid, 4096);
    let Out::Blocked(Some(at)) = w.sys(pid, nr::READ, &[bfd, buf, 4096]) else { panic!("not blocked with a deadline") };
    assert_eq!(at, w.h.now + crate::kmsg::POLL_NS);
    w.klog_add("arrived", 5);
    w.h.now = at;
    assert!(matches!(w.resume(pid), Out::Val(n) if n == "6,5,5,-;arrived\n".len() as i64));
    // fstat: char 1:11; /proc/self/fd names it.
    let st = w.scratch(pid, 4096);
    assert_eq!(w.call(pid, nr::FSTAT, &[fd, st, 0]), 0);
    assert_eq!(g32(&w.peek(pid, st + 24, 4), 0) & 0o170000, 0o020000);
    assert_eq!(u64::from_le_bytes(w.peek(pid, st + 40, 8).try_into().unwrap()), crate::vfs::makedev(1, 11));
    w.exit(pid, 0);
    w.l.reap(pid);
    w.assert_no_leaks();
}

#[test]
fn kmsg_and_syslog_need_the_kernel_log_capability() {
    let mut w = world();
    for i in 0..5 {
        w.klog_add(&format!("line {i}"), i * 1_000_000 + 42);
    }
    let ro = w.start("/bin/prog", &["ro"], Rights::READ);
    assert_eq!(w.open(ro, "/dev/kmsg", O_NONBLOCK), -EACCES);
    let buf = w.scratch(ro, 4096);
    assert_eq!(w.call(ro, nr::SYSLOG, &[3, buf, 4096]), -EPERM);
    assert_eq!(w.call(ro, nr::SYSLOG, &[10, 0, 0]), -EPERM);
    let pid = w.start("/bin/prog", &["dmesg"], rw());
    let buf = w.scratch(pid, 4096);
    assert_eq!(w.call(pid, nr::SYSLOG, &[10, 0, 0]), crate::kmsg::LOG_BYTES as i64);
    let all = "<6>[    0.000042] line 0\n<6>[    1.000042] line 1\n<6>[    2.000042] line 2\n<6>[    3.000042] line 3\n<6>[    4.000042] line 4\n";
    assert_eq!(w.call(pid, nr::SYSLOG, &[9, 0, 0]), all.len() as i64);
    assert_eq!(w.call(pid, nr::SYSLOG, &[3, buf, 4096]), all.len() as i64);
    assert_eq!(w.peek(pid, buf, all.len()), all.as_bytes());
    // A short buffer: the newest records that fit, oldest first.
    let n = w.call(pid, nr::SYSLOG, &[3, buf, 60]);
    assert_eq!(n, 50);
    assert_eq!(w.peek(pid, buf, 50), b"<6>[    3.000042] line 3\n<6>[    4.000042] line 4\n");
    assert_eq!(w.call(pid, nr::SYSLOG, &[0, 0, 0]), 0);
    assert_eq!(w.call(pid, nr::SYSLOG, &[2, buf, 4096]), -EPERM, "no destructive READ");
    assert_eq!(w.call(pid, nr::SYSLOG, &[5, 0, 0]), -EPERM, "no CLEAR");
    assert_eq!(w.call(pid, nr::SYSLOG, &[11, 0, 0]), -EINVAL);
    assert_eq!(w.call(pid, nr::SYSLOG, &[3, 0, 10]), -EINVAL);
    for p in [ro, pid] {
        w.exit(p, 0);
        w.l.reap(p);
    }
    w.assert_no_leaks();
}
