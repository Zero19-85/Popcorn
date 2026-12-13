//! Pseudo-terminals ([`crate::pty`]) and controlling terminals
//! ([`crate::tty`]).

use super::*;

const O_NOCTTY: u64 = 0o400;
const O_NONBLOCK: u64 = 0o4000;
const TCGETS: u64 = 0x5401;
const TCSETS: u64 = 0x5402;
const TIOCSCTTY: u64 = 0x540e;
const TIOCSPGRP: u64 = 0x5410;
const TIOCGWINSZ: u64 = 0x5413;
const TIOCSWINSZ: u64 = 0x5414;
const FIONREAD: u64 = 0x541b;
const TIOCGPTN: u64 = 0x8004_5430;
const TIOCSPTLCK: u64 = 0x4004_5431;
const ICANON: u32 = 0x2;
const ECHO: u32 = 0x8;

/// Open `/dev/ptmx`, unlock it: (master fd, pair index).
fn new_pty(w: &mut World, pid: Id) -> (u64, u32) {
    let m = w.open(pid, "/dev/ptmx", O_RDWR);
    assert!(m >= 0, "open /dev/ptmx: {m}");
    let b = w.scratch(pid, 4096);
    assert_eq!(w.call(pid, nr::IOCTL, &[m as u64, TIOCGPTN, b]), 0);
    let n = u32::from_le_bytes(w.peek(pid, b, 4).try_into().unwrap());
    w.poke(pid, b, &0u32.to_le_bytes());
    assert_eq!(w.call(pid, nr::IOCTL, &[m as u64, TIOCSPTLCK, b]), 0);
    (m as u64, n)
}

/// Everything readable on `fd` now (`O_NONBLOCK` reads until `EAGAIN`).
fn drain(w: &mut World, pid: Id, fd: u64) -> Vec<u8> {
    let b = w.scratch(pid, 8192);
    let mut out = Vec::new();
    loop {
        match w.sys(pid, nr::READ, &[fd, b, 8192]) {
            Out::Val(n) if n > 0 => out.extend(w.peek(pid, b, n as usize)),
            Out::Blocked(_) => {
                // A blocking descriptor: take the waiter back off.
                break;
            }
            _ => break,
        }
    }
    out
}

fn set_nonblock(w: &mut World, pid: Id, fd: u64) {
    assert_eq!(w.call(pid, nr::FCNTL, &[fd, 4, O_NONBLOCK | O_RDWR]), 0);
}

fn termios(w: &mut World, pid: Id, fd: u64, f: impl FnOnce(&mut u32)) {
    let b = w.scratch(pid, 4096);
    assert_eq!(w.call(pid, nr::IOCTL, &[fd, TCGETS, b]), 0);
    let mut t = w.peek(pid, b, 36);
    let mut lflag = u32::from_le_bytes(t[12..16].try_into().unwrap());
    f(&mut lflag);
    t[12..16].copy_from_slice(&lflag.to_le_bytes());
    w.poke(pid, b, &t);
    assert_eq!(w.call(pid, nr::IOCTL, &[fd, TCSETS, b]), 0);
}

#[test]
fn ptmx_makes_a_locked_pair_whose_slave_opens_once_unlocked() {
    let mut w = world();
    let pid = w.start("/bin/prog", &["prog"], rw());
    let m = w.open(pid, "/dev/ptmx", O_RDWR) as u64;
    let b = w.scratch(pid, 4096);
    assert_eq!(w.call(pid, nr::IOCTL, &[m, TIOCGPTN, b]), 0);
    assert_eq!(w.peek(pid, b, 4), 0u32.to_le_bytes(), "the first pair is 0");
    assert_eq!(w.open(pid, "/dev/pts/0", O_RDWR), -EIO, "still locked");
    let names: Vec<String> = {
        let d = w.open(pid, "/dev/pts", 0o200000);
        let n = w.call(pid, nr::GETDENTS64, &[d as u64, b, 4096]);
        w.call(pid, nr::CLOSE, &[d as u64]);
        dirents(&w.peek(pid, b, n as usize)).into_iter().map(|(n, _)| n).filter(|n| !n.starts_with('.')).collect()
    };
    assert_eq!(names, ["0"], "/dev/pts lists the pair");
    w.poke(pid, b, &0u32.to_le_bytes());
    assert_eq!(w.call(pid, nr::IOCTL, &[m, TIOCSPTLCK, b]), 0);
    let s = w.open(pid, "/dev/pts/0", O_RDWR | O_NOCTTY) as u64;
    assert!(s as i64 >= 0);
    assert_eq!(w.open(pid, "/dev/pts/1", O_RDWR), -ENOENT);
    assert_eq!(w.open(pid, "/dev/pts/00", O_RDWR), -ENOENT);
    // Both ends are terminals; the slave is char 136:0, the master 5:2.
    assert_eq!(w.call(pid, nr::IOCTL, &[m, TCGETS, b]), 0);
    assert_eq!(w.call(pid, nr::IOCTL, &[s, TCGETS, b]), 0);
    let p = w.cstr(pid, &format!("/proc/self/fd/{s}"));
    let n = w.call(pid, nr::READLINK, &[p, b, 100]);
    assert_eq!(w.peek(pid, b, n as usize), b"/dev/pts/0");
    let p = w.cstr(pid, &format!("/proc/self/fd/{m}"));
    let n = w.call(pid, nr::READLINK, &[p, b, 100]);
    assert_eq!(w.peek(pid, b, n as usize), b"/dev/ptmx");
    let path = w.cstr(pid, "/dev/pts/0");
    assert_eq!(w.call(pid, nr::STAT, &[path, b]), 0);
    assert_eq!(w.u64_at(pid, b + 40), crate::vfs::makedev(136, 0), "st_rdev");
    // A second pair gets the next index.
    let (m2, n2) = new_pty(&mut w, pid);
    assert_eq!(n2, 1);
    assert_eq!(w.l.pty_residue(), 2);
    for fd in [s, m, m2] {
        assert_eq!(w.call(pid, nr::CLOSE, &[fd]), 0);
    }
    assert_eq!(w.l.pty_residue(), 0, "both pairs freed");
    w.exit(pid, 0);
    w.l.reap(pid);
    w.assert_no_leaks();
}

#[test]
fn the_slave_edits_lines_and_echoes_them_to_the_master() {
    let mut w = world();
    let pid = w.start("/bin/prog", &["prog"], rw());
    let (m, n) = new_pty(&mut w, pid);
    let s = w.open(pid, &format!("/dev/pts/{n}"), O_RDWR | O_NOCTTY) as u64;
    set_nonblock(&mut w, pid, m);
    let reader = w.call(pid, nr::FORK, &[]) as Id;
    let b = w.scratch(reader, 4096);

    // The slave's reader blocks until a whole line is typed.
    assert_eq!(w.sys(reader, nr::READ, &[s, b, 100]), Out::Blocked(None));
    assert_eq!(w.write_str(pid, m as i64, b"lx\x7fs -l"), 7);
    assert!(!w.take_woken(reader), "no line yet");
    assert_eq!(w.write_str(pid, m as i64, b"\r"), 1, "Enter (ICRNL)");
    assert!(w.take_woken(reader));
    assert_eq!(w.resume(reader), Out::Val(6));
    assert_eq!(w.peek(reader, b, 6), b"ls -l\n");
    // The master reads the echo: erase as backspace-space-backspace, the
    // newline as \r\n (ONLCR).
    assert_eq!(drain(&mut w, pid, m), b"lx\x08 \x08s -l\r\n");
    // Slave output reaches the master with \n as \r\n.
    assert_eq!(w.write_str(reader, s as i64, b"total 0\n"), 8);
    assert_eq!(drain(&mut w, pid, m), b"total 0\r\n");
    // FIONREAD on both ends.
    assert_eq!(w.write_str(pid, m as i64, b"abc\n"), 4);
    assert_eq!(w.call(reader, nr::IOCTL, &[s, FIONREAD, b]), 0);
    assert_eq!(w.peek(reader, b, 4), 4u32.to_le_bytes());
    assert_eq!(w.call(pid, nr::IOCTL, &[m, FIONREAD, b]), 0);
    assert_eq!(w.peek(pid, b, 4), 5u32.to_le_bytes(), "echo abc\\r\\n");
    let _ = drain(&mut w, pid, m);
    assert_eq!(w.call(reader, nr::READ, &[s, b, 100]), 4);

    // Raw mode without echo: every byte at once, nothing echoed.
    termios(&mut w, reader, s, |l| *l &= !(ICANON | ECHO));
    assert_eq!(w.write_str(pid, m as i64, b"\x1b[A"), 3);
    assert_eq!(w.call(reader, nr::READ, &[s, b, 100]), 3);
    assert_eq!(w.peek(reader, b, 3), b"\x1b[A");
    assert!(drain(&mut w, pid, m).is_empty(), "no echo");

    // The console terminal saw none of it.
    w.l.attach_tty();
    let cb = w.scratch(pid, 4096);
    set_nonblock(&mut w, pid, 0);
    assert_eq!(w.call(pid, nr::READ, &[0, cb, 100]), -EAGAIN);

    w.exit(reader, 0);
    w.l.reap(reader);
    for fd in [s, m] {
        assert_eq!(w.call(pid, nr::CLOSE, &[fd]), 0);
    }
    w.exit(pid, 0);
    w.l.reap(pid);
    w.assert_no_leaks();
}

#[test]
fn ctrl_c_and_ctrl_d_reach_the_slaves_session_not_the_console() {
    let mut w = world();
    let pid = w.start("/bin/prog", &["prog"], rw());
    w.l.attach_tty();
    let (m, n) = new_pty(&mut w, pid);
    set_nonblock(&mut w, pid, m);
    let b = w.scratch(pid, 4096);
    // The console's foreground group: a child (in a group of its own) ^C on
    // the console would end.
    let console_fg = w.call(pid, nr::FORK, &[]) as Id;
    w.poke(pid, b, &(console_fg as u32).to_le_bytes());
    assert_eq!(w.call(pid, nr::IOCTL, &[0, TIOCSPGRP, b]), -EPERM, "no such group yet");
    assert_eq!(w.call(pid, nr::SETPGID, &[console_fg as u64, 0]), 0);
    assert_eq!(w.call(pid, nr::IOCTL, &[0, TIOCSPGRP, b]), 0);

    // A shell's start: fork, setsid (no controlling terminal: /dev/tty is
    // ENXIO), open the slave (now it is), /dev/tty is the slave.
    let sh = w.call(pid, nr::FORK, &[]) as Id;
    assert_eq!(w.call(sh, nr::GETSID, &[0]), i64::from(pid), "inherits the session");
    assert_eq!(w.call(sh, nr::SETSID, &[]), i64::from(sh));
    assert_eq!(w.call(sh, nr::SETSID, &[]), -EPERM, "already a session leader");
    assert_eq!(w.call(pid, nr::GETSID, &[sh as u64]), i64::from(sh));
    assert_eq!(w.open(sh, "/dev/tty", O_RDWR), -ENXIO);
    let s = w.open(sh, &format!("/dev/pts/{n}"), O_RDWR) as u64;
    let t = w.open(sh, "/dev/tty", O_RDWR) as u64;
    let sb = w.scratch(sh, 4096);
    let p = w.cstr(sh, &format!("/proc/self/fd/{t}"));
    let k = w.call(sh, nr::READLINK, &[p, sb, 100]);
    assert_eq!(w.peek(sh, sb, k as usize), format!("/dev/pts/{n}").as_bytes(), "/dev/tty is the pty");
    let stat = String::from_utf8(w.slurp(sh, "/proc/self/stat")).unwrap();
    let f: Vec<&str> = stat.rsplit_once(") ").unwrap().1.split(' ').collect();
    assert_eq!(
        (f[3], f[4], f[5]),
        (sh.to_string().as_str(), (136u64 << 8 | u64::from(n)).to_string().as_str(), sh.to_string().as_str()),
        "session, tty_nr, tpgid"
    );
    // The parent still has the console.
    let ct = w.open(pid, "/dev/tty", O_RDWR) as u64;
    let p = w.cstr(pid, &format!("/proc/self/fd/{ct}"));
    let k = w.call(pid, nr::READLINK, &[p, b, 100]);
    assert_eq!(w.peek(pid, b, k as usize), b"/dev/tty");
    // A second session cannot take a terminal another session owns.
    let other = w.call(pid, nr::FORK, &[]) as Id;
    assert_eq!(w.call(other, nr::SETSID, &[]), i64::from(other));
    let s2 = w.open(other, &format!("/dev/pts/{n}"), O_RDWR) as u64;
    assert_eq!(w.call(other, nr::IOCTL, &[s2, TIOCSCTTY, 0]), -EPERM);
    assert_eq!(w.open(other, "/dev/tty", O_RDWR), -ENXIO, "opening it did not attach it either");
    w.exit(other, 0);
    w.l.reap(other);

    // ^D on an empty line: the shell reads end of file.
    assert_eq!(w.write_str(pid, m as i64, b"\x04"), 1);
    assert_eq!(w.call(sh, nr::READ, &[s, sb, 100]), 0);
    // ^C on the master ends the slave's foreground group (the shell), and
    // only it: the console's foreground child lives on.
    assert_eq!(w.write_str(pid, m as i64, b"sleep 9\x03"), 8);
    w.pump();
    assert_eq!(w.sys(sh, nr::GETPID, &[]), Out::Exit);
    assert_eq!(w.l.exit_status(sh), Some(ExitStatus::Signal(2)), "SIGINT");
    assert_eq!(w.call(console_fg, nr::GETPID, &[]), i64::from(console_fg), "the console's group untouched");
    assert_eq!(drain(&mut w, pid, m), b"sleep 9^C\r\n", "echo of the killed line");
    w.l.reap(sh);
    // And ^C on the console still reaches the console's group.
    w.l.tty_input(&mut w.h, &[3]);
    w.pump();
    assert_eq!(w.sys(console_fg, nr::GETPID, &[]), Out::Exit);
    w.l.reap(console_fg);
    for fd in [ct, m] {
        assert_eq!(w.call(pid, nr::CLOSE, &[fd]), 0);
    }
    w.exit(pid, 0);
    w.l.reap(pid);
    w.assert_no_leaks();
}

#[test]
fn each_pair_has_its_own_window_size() {
    let mut w = world();
    let pid = w.start("/bin/prog", &["prog"], rw());
    let (m0, _) = new_pty(&mut w, pid);
    let (m1, n1) = new_pty(&mut w, pid);
    let s1 = w.open(pid, &format!("/dev/pts/{n1}"), O_RDWR | O_NOCTTY) as u64;
    let b = w.scratch(pid, 4096);
    let ws = |w: &mut World, fd: u64| {
        assert_eq!(w.call(pid, nr::IOCTL, &[fd, TIOCGWINSZ, b]), 0);
        w.peek(pid, b, 8).chunks(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect::<Vec<_>>()
    };
    assert_eq!(ws(&mut w, m1), [0, 0, 0, 0], "a new pair has no size yet");
    // The terminal window sets it on the master; the slave's program sees it.
    w.poke(pid, b, &[40u16, 132, 1056, 640].iter().flat_map(|v| v.to_le_bytes()).collect::<Vec<_>>());
    assert_eq!(w.call(pid, nr::IOCTL, &[m1, TIOCSWINSZ, b]), 0);
    assert_eq!(ws(&mut w, s1), [40, 132, 1056, 640]);
    assert_eq!(ws(&mut w, m0), [0, 0, 0, 0], "pair 0 unchanged");
    assert_eq!(ws(&mut w, 0), [25, 80, 0, 0], "the console unchanged");
    for fd in [s1, m1, m0] {
        assert_eq!(w.call(pid, nr::CLOSE, &[fd]), 0);
    }
    w.exit(pid, 0);
    w.l.reap(pid);
    w.assert_no_leaks();
}

#[test]
fn hang_up_works_in_both_directions() {
    let mut w = world();
    let pid = w.start("/bin/prog", &["prog"], rw());
    let b = w.scratch(pid, 4096);

    // The master closes: a blocked slave reader wakes to end of file, slave
    // writes fail with EIO, poll reports HUP, the session loses its
    // controlling terminal.
    let (m, n) = new_pty(&mut w, pid);
    let sh = w.call(pid, nr::FORK, &[]) as Id;
    assert_eq!(w.call(sh, nr::CLOSE, &[m]), 0, "the shell keeps no master");
    assert_eq!(w.call(sh, nr::SETSID, &[]), i64::from(sh));
    let s = w.open(sh, &format!("/dev/pts/{n}"), O_RDWR) as u64;
    let sb = w.scratch(sh, 4096);
    assert_eq!(w.sys(sh, nr::READ, &[s, sb, 100]), Out::Blocked(None));
    assert_eq!(w.call(pid, nr::CLOSE, &[m]), 0);
    assert!(w.take_woken(sh));
    assert_eq!(w.resume(sh), Out::Val(0), "end of file");
    assert_eq!(w.write_str(sh, s as i64, b"x"), -EIO);
    w.poke(sh, sb, &[(s as i32).to_le_bytes(), [5, 0, 0, 0]].concat());
    assert_eq!(w.call(sh, nr::POLL, &[sb, 1, 0]), 1);
    assert_ne!(u16::from_le_bytes([w.peek(sh, sb + 6, 2)[0], w.peek(sh, sb + 6, 2)[1]]) & 0x10, 0, "POLLHUP");
    assert_eq!(w.open(sh, "/dev/tty", O_RDWR), -ENXIO, "no controlling terminal any more");
    assert_eq!(w.open(sh, &format!("/dev/pts/{n}"), O_RDWR), -EIO, "a hung-up pair cannot be reopened");
    assert_eq!(w.l.pty_residue(), 1, "the slave still holds the pair");
    w.exit(sh, 0);
    w.l.reap(sh);
    assert_eq!(w.l.pty_residue(), 0);

    // Every slave closes: the master reads what is left, then EIO; poll
    // reports HUP; writes fail with EIO.
    let (m, n) = new_pty(&mut w, pid);
    let s = w.open(pid, &format!("/dev/pts/{n}"), O_RDWR | O_NOCTTY) as u64;
    let reader = w.call(pid, nr::FORK, &[]) as Id;
    let rb = w.scratch(reader, 4096);
    assert_eq!(w.write_str(pid, s as i64, b"bye"), 3);
    assert_eq!(w.call(pid, nr::CLOSE, &[s]), 0);
    assert_eq!(w.call(reader, nr::CLOSE, &[s]), 0);
    assert_eq!(w.call(reader, nr::READ, &[m, rb, 100]), 3, "what the slave wrote first");
    assert_eq!(w.call(reader, nr::READ, &[m, rb, 100]), -EIO);
    assert_eq!(w.write_str(pid, m as i64, b"x"), -EIO);
    w.poke(pid, b, &[(m as i32).to_le_bytes(), [1, 0, 0, 0]].concat());
    assert_eq!(w.call(pid, nr::POLL, &[b, 1, 0]), 1);
    assert_ne!(w.peek(pid, b + 6, 1)[0] & 0x10, 0, "POLLHUP");
    w.exit(reader, 0);
    w.l.reap(reader);
    assert_eq!(w.l.pty_residue(), 1, "the master still holds the pair");
    assert_eq!(w.call(pid, nr::CLOSE, &[m]), 0);
    assert_eq!(w.l.pty_residue(), 0);

    // A process that dies with both ends open leaves no pair behind.
    let leaker = w.call(pid, nr::FORK, &[]) as Id;
    let (_, n) = new_pty(&mut w, leaker);
    let _ = w.open(leaker, &format!("/dev/pts/{n}"), O_RDWR);
    w.exit(leaker, 1);
    w.l.reap(leaker);
    w.exit(pid, 0);
    w.l.reap(pid);
    w.assert_no_leaks();
}

#[test]
fn epoll_and_full_buffers_on_both_ends() {
    let mut w = world();
    let pid = w.start("/bin/prog", &["prog"], rw());
    let (m, n) = new_pty(&mut w, pid);
    let s = w.open(pid, &format!("/dev/pts/{n}"), O_RDWR | O_NOCTTY) as u64;
    let app = w.call(pid, nr::FORK, &[]) as Id;

    // A terminal window waits on its master with epoll; the program's
    // output wakes it.
    let ep = w.call(pid, nr::EPOLL_CREATE1, &[0]) as u64;
    let ev = w.scratch(pid, 4096);
    w.poke(pid, ev, &[1u32.to_le_bytes().as_slice(), &9u64.to_le_bytes()].concat());
    assert_eq!(w.call(pid, nr::EPOLL_CTL, &[ep, 1, m, ev]), 0);
    assert_eq!(w.sys(pid, nr::EPOLL_WAIT, &[ep, ev + 64, 4, u64::MAX]), Out::Blocked(None));
    assert_eq!(w.write_str(app, s as i64, b"$ "), 2);
    assert!(w.take_woken(pid));
    assert_eq!(w.resume(pid), Out::Val(1));
    assert_eq!(w.u64_at(pid, ev + 64 + 4), 9);
    assert_eq!(drain_nb(&mut w, pid, m), b"$ ");

    // The program writes more than the master side holds: the write stops
    // at 4 KiB (with O_NONBLOCK: EAGAIN), and a master read lets it go on.
    let big = vec![b'x'; 5000];
    let ab = w.scratch(app, 8192);
    w.poke(app, ab, &big);
    assert_eq!(w.call(app, nr::WRITE, &[s, ab, 5000]), 4096);
    assert_eq!(w.sys(app, nr::WRITE, &[s, ab, 904]), Out::Blocked(None));
    let mb = w.scratch(pid, 8192);
    assert_eq!(w.call(pid, nr::READ, &[m, mb, 1000]), 1000);
    assert!(w.take_woken(app));
    assert_eq!(w.resume(app), Out::Val(904));
    set_nonblock(&mut w, app, s);
    assert_eq!(w.call(app, nr::WRITE, &[s, ab, 200]), 96, "what still fits");
    assert_eq!(w.call(app, nr::WRITE, &[s, ab, 1]), -EAGAIN);
    assert_eq!(drain_nb(&mut w, pid, m).len(), 4096);

    // Typed input the program does not read: in raw mode the master's
    // writer waits once 4 KiB are held, and the program's read lets it go on.
    termios(&mut w, app, s, |l| *l &= !(ICANON | ECHO));
    assert_eq!(w.call(pid, nr::FCNTL, &[m, 4, 0]), 0, "a blocking master again");
    let pb = w.scratch(pid, 8192);
    w.poke(pid, pb, &big);
    assert_eq!(w.call(pid, nr::WRITE, &[m, pb, 5000]), 4096);
    assert_eq!(w.sys(pid, nr::WRITE, &[m, pb, 10]), Out::Blocked(None));
    assert_eq!(w.call(app, nr::READ, &[s, ab, 8192]), 4096);
    assert!(w.take_woken(pid));
    assert_eq!(w.resume(pid), Out::Val(10));

    w.exit(app, 0);
    w.l.reap(app);
    for fd in [ep, s, m] {
        assert_eq!(w.call(pid, nr::CLOSE, &[fd]), 0);
    }
    w.exit(pid, 0);
    w.l.reap(pid);
    w.assert_no_leaks();
}

/// Everything readable on non-blocking `fd`.
fn drain_nb(w: &mut World, pid: Id, fd: u64) -> Vec<u8> {
    set_nonblock(w, pid, fd);
    drain(w, pid, fd)
}
