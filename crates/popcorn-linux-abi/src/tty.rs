//! The terminal line discipline, shared by the console terminal
//! ([`crate::input`]) and every pseudo-terminal slave ([`crate::pty`]):
//! termios, canonical editing (erase, kill, `^D` end of file), echo (control
//! characters as `^X` with `ECHOCTL`), `ISIG` (`^C`), the foreground process
//! group and the window size; output processing (`OPOST | ONLCR`: `\n` as
//! `\r\n`) for pty output. Also each process's controlling terminal
//! ([`Ctty`]) and the session calls around it (`setsid`, `getsid`,
//! `TIOCSCTTY`, `/dev/tty`).

use alloc::collections::{BTreeSet, VecDeque};
use alloc::vec::Vec;

use crate::errno::*;
use crate::linux::{Host, Id, Linux, Ret, SysResult};
use crate::mm::UserSpace;

/// Bytes a terminal holds (typed but unread).
pub const TTY_BUF: usize = 4096;

/// termios as stored (`struct termios`, kernel layout, 36 bytes used of 60).
#[derive(Clone, Copy, Debug)]
pub(crate) struct Termios {
    iflag: u32,
    oflag: u32,
    cflag: u32,
    lflag: u32,
    line: u8,
    cc: [u8; 19],
}

const ICRNL: u32 = 0x100;
const OPOST: u32 = 0x1;
const ONLCR: u32 = 0x4;
const ISIG: u32 = 0x1;
pub(crate) const ICANON: u32 = 0x2;
const ECHO: u32 = 0x8;
const ECHOE: u32 = 0x10;
/// Echo control characters as `^X` (DEL as `^?`), as Linux does by default.
const ECHOCTL: u32 = 0x200;
const VINTR: usize = 0;
const VERASE: usize = 2;
const VKILL: usize = 3;
const VEOF: usize = 4;

/// Echo byte `b` under local modes `lflag` (with `ECHO` set): a control
/// character other than Tab and newline as `^X` with `ECHOCTL` (so an ESC
/// typed on a line never starts an escape sequence on the console), else
/// the byte itself.
fn echo_byte(echo: &mut Vec<u8>, lflag: u32, b: u8) {
    if lflag & ECHOCTL != 0 && (b < 0x20 && b != b'\t' && b != b'\n' || b == 0x7f) {
        echo.extend_from_slice(&[b'^', b ^ 0x40]);
    } else {
        echo.push(b);
    }
}

impl Default for Termios {
    fn default() -> Self {
        let mut cc = [0u8; 19];
        cc[VINTR] = 3;
        cc[1] = 0x1c; // VQUIT
        cc[VERASE] = 0x7f;
        cc[VKILL] = 0x15;
        cc[VEOF] = 4;
        cc[6] = 1; // VMIN
        Self { iflag: ICRNL | 0x400, oflag: OPOST | ONLCR, cflag: 0xbf, lflag: 0x8a3b, line: 0, cc }
    }
}

impl Termios {
    pub(crate) fn encode(&self) -> [u8; 36] {
        let mut b = [0u8; 36];
        for (i, v) in [self.iflag, self.oflag, self.cflag, self.lflag].into_iter().enumerate() {
            b[4 * i..4 * i + 4].copy_from_slice(&v.to_le_bytes());
        }
        b[16] = self.line;
        b[17..36].copy_from_slice(&self.cc);
        b
    }

    pub(crate) fn decode(b: &[u8; 36]) -> Self {
        let w = |i: usize| u32::from_le_bytes(b[4 * i..4 * i + 4].try_into().expect("4"));
        let mut cc = [0u8; 19];
        cc.copy_from_slice(&b[17..36]);
        Self { iflag: w(0), oflag: w(1), cflag: w(2), lflag: w(3), line: b[16], cc }
    }

    /// Output processing: whether `\n` goes out as `\r\n` (`OPOST |
    /// ONLCR`, the default).
    pub(crate) fn onlcr(&self) -> bool {
        self.oflag & (OPOST | ONLCR) == OPOST | ONLCR
    }
}

/// A terminal: line discipline state, readers, foreground group, size.
#[derive(Debug, Default)]
pub(crate) struct Tty {
    /// Input can arrive (the console: a keyboard is attached; a pty slave:
    /// its master is open). Otherwise reads see end of file.
    pub(crate) attached: bool,
    pub(crate) termios: Termios,
    /// The line being edited (canonical mode).
    pub(crate) line: Vec<u8>,
    /// Completed input: lines (canonical) or bytes (raw); an empty chunk is
    /// an end-of-file mark (`^D` on an empty line).
    pub(crate) ready: VecDeque<Vec<u8>>,
    /// Threads waiting for this terminal (to read; on a pty slave also for
    /// room to write).
    pub(crate) waiters: BTreeSet<Id>,
    /// Foreground process group (0: none set; then `^C` reaches nobody).
    pub(crate) fg: Id,
    /// `struct winsize`: rows, columns, width and height in pixels.
    pub(crate) winsize: Winsize,
}

/// The terminal's `struct winsize`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Winsize {
    pub(crate) rows: u16,
    pub(crate) cols: u16,
    pub(crate) xpixel: u16,
    pub(crate) ypixel: u16,
}

impl Default for Winsize {
    /// 80x25 with no pixel size: a serial-only boot.
    fn default() -> Self {
        Self { rows: 25, cols: 80, xpixel: 0, ypixel: 0 }
    }
}

impl Winsize {
    pub(crate) fn encode(self) -> [u8; 8] {
        let mut w = [0u8; 8];
        for (i, v) in [self.rows, self.cols, self.xpixel, self.ypixel].into_iter().enumerate() {
            w[2 * i..2 * i + 2].copy_from_slice(&v.to_le_bytes());
        }
        w
    }

    pub(crate) fn decode(b: &[u8; 8]) -> Self {
        let h = |i: usize| u16::from_le_bytes([b[2 * i], b[2 * i + 1]]);
        Self { rows: h(0), cols: h(1), xpixel: h(2), ypixel: h(3) }
    }
}

/// What [`Tty::feed`] did.
pub(crate) struct Fed {
    /// Input bytes taken.
    pub(crate) used: usize,
    /// `^C` was typed (with `ISIG`): interrupt the foreground group.
    pub(crate) interrupt: bool,
}

impl Tty {
    pub(crate) fn held(&self) -> usize {
        self.line.len() + self.ready.iter().map(Vec::len).sum::<usize>()
    }

    /// Bytes ready to read (`FIONREAD`).
    pub(crate) fn pending(&self) -> usize {
        self.ready.iter().map(Vec::len).sum()
    }

    /// Whether a writer feeding this terminal must wait for a reader: it is
    /// full and a reader can make room (unread input is ready).
    pub(crate) fn full(&self) -> bool {
        self.held() >= TTY_BUF && !self.ready.is_empty()
    }

    /// Run typed `bytes` through the line discipline, echo into `echo`.
    /// When the terminal is full a byte is dropped (Linux beeps), or with
    /// `stop` the feed ends there if a reader can make room ([`Tty::full`]:
    /// a pty master's writer waits for it).
    pub(crate) fn feed(&mut self, bytes: &[u8], echo: &mut Vec<u8>, stop: bool) -> Fed {
        let tm = self.termios;
        let mut interrupt = false;
        for (i, &b0) in bytes.iter().enumerate() {
            let b = if b0 == b'\r' && tm.iflag & ICRNL != 0 { b'\n' } else { b0 };
            if tm.lflag & ISIG != 0 && b == tm.cc[VINTR] && b != 0 {
                self.line.clear();
                interrupt = true;
                if tm.lflag & ECHO != 0 {
                    echo.extend_from_slice(b"^C\n");
                }
                continue;
            }
            if self.held() >= TTY_BUF && b != b'\n' {
                if stop && self.full() {
                    return Fed { used: i, interrupt };
                }
                continue; // full: drop (Linux beeps)
            }
            if tm.lflag & ICANON == 0 {
                match self.ready.back_mut() {
                    Some(last) if !last.is_empty() => last.push(b),
                    _ => self.ready.push_back(alloc::vec![b]),
                }
                if tm.lflag & ECHO != 0 {
                    echo_byte(echo, tm.lflag, b);
                }
                continue;
            }
            if b == tm.cc[VERASE] || b == 8 {
                // Erase one character (a whole UTF-8 sequence).
                while let Some(c) = self.line.pop() {
                    if c & 0xc0 != 0x80 {
                        break;
                    }
                }
                if tm.lflag & ECHOE != 0 {
                    echo.extend_from_slice(b"\x08 \x08");
                }
            } else if b == tm.cc[VKILL] {
                self.line.clear();
                if tm.lflag & ECHO != 0 {
                    echo.push(b'\n');
                }
            } else if b == tm.cc[VEOF] {
                // ^D: hand over the line as it is; on an empty line, EOF.
                let line = core::mem::take(&mut self.line);
                self.ready.push_back(line);
            } else if b == b'\n' {
                let mut line = core::mem::take(&mut self.line);
                line.push(b'\n');
                self.ready.push_back(line);
                if tm.lflag & ECHO != 0 {
                    echo.push(b'\n');
                }
            } else {
                self.line.push(b);
                if tm.lflag & ECHO != 0 {
                    echo_byte(echo, tm.lflag, b);
                }
            }
        }
        Fed { used: bytes.len(), interrupt }
    }
}

/// A terminal as the personality names it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Term {
    /// The console terminal.
    Console,
    /// Pseudo-terminal pair `n` (its slave side's line discipline).
    Pty(u32),
}

/// A process's controlling terminal: `/dev/tty`, and the terminal whose
/// hang-up detaches its session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Ctty {
    /// None: `/dev/tty` fails with `ENXIO` (after `setsid`, until the
    /// session leader opens a pty slave or calls `TIOCSCTTY`).
    None,
    /// The console (every process the kernel starts, and its children).
    Console,
    /// Pseudo-terminal pair `n`.
    Pty(u32),
}

impl Ctty {
    /// `/proc/<pid>/stat` `tty_nr`.
    pub(crate) fn dev(self) -> u64 {
        match self {
            Ctty::None => 0,
            Ctty::Console => crate::vfs::makedev(5, 1),
            Ctty::Pty(n) => crate::vfs::makedev(136, n),
        }
    }
}

impl<S: UserSpace> Linux<S> {
    /// The line discipline of terminal `t` (`None`: a pair that is gone).
    pub(crate) fn term(&self, t: Term) -> Option<&Tty> {
        match t {
            Term::Console => Some(&self.input.tty),
            Term::Pty(n) => self.ptys.pairs.get(&n).map(|p| &p.tty),
        }
    }

    pub(crate) fn term_mut(&mut self, t: Term) -> Option<&mut Tty> {
        match t {
            Term::Console => Some(&mut self.input.tty),
            Term::Pty(n) => self.ptys.pairs.get_mut(&n).map(|p| &mut p.tty),
        }
    }

    /// `^C`: end the foreground group `fg`'s processes with `SIGINT` (those
    /// that ignore it stay).
    pub(crate) fn interrupt_group<H: Host<Space = S>>(&mut self, host: &mut H, fg: Id) {
        if fg <= 0 {
            return;
        }
        // Process groups are processes here (`getpgrp() == getpid()`).
        let ignores = self.procs.get(&fg).is_none_or(|p| p.zombie.is_some() || p.actions.get(2).handler == 1);
        if !ignores {
            self.stats.kills += 1;
            self.exit_group(host, fg, crate::linux::ExitStatus::Signal(2), None);
        }
    }

    /// Read input from terminal `t`. `Ok(None)`: would block (waiter
    /// registered). A detached terminal (no keyboard; a hung-up pty) reads
    /// as end of file.
    pub(crate) fn term_read(
        &mut self,
        tid: Id,
        t: Term,
        iov: &[(u64, usize)],
        nonblock: bool,
    ) -> Result<Option<usize>, Errno> {
        let room = iov.iter().fold(0usize, |a, v| a.saturating_add(v.1));
        let tty = self.term_mut(t).ok_or(EIO)?;
        if !tty.attached || room == 0 {
            return Ok(Some(0));
        }
        let Some(front) = tty.ready.front() else {
            if nonblock {
                return Err(EAGAIN);
            }
            tty.waiters.insert(tid);
            return Ok(None);
        };
        if front.is_empty() {
            tty.ready.pop_front(); // end of file, once
            return Ok(Some(0));
        }
        let k = front.len().min(room);
        let data = front[..k].to_vec();
        let n = self.scatter(tid, iov, &data)?;
        if let Some(tty) = self.term_mut(t)
            && let Some(front) = tty.ready.front_mut()
        {
            front.drain(..n);
            if front.is_empty() {
                tty.ready.pop_front();
            }
        }
        if let Term::Pty(n) = t {
            // Room for the master's writer.
            self.pty_wake_master(n);
        }
        Ok(Some(n))
    }

    /// Terminal ioctls on `t` (`None`: not a terminal request).
    pub(crate) fn term_ioctl(&mut self, tid: Id, pid: Id, t: Term, req: u32, arg: u64) -> Option<SysResult> {
        const TCGETS: u32 = 0x5401;
        const TCSETS: u32 = 0x5402;
        const TCSETSF: u32 = 0x5404;
        const TIOCGPGRP: u32 = 0x540f;
        const TIOCSPGRP: u32 = 0x5410;
        const TIOCGWINSZ: u32 = 0x5413;
        const TIOCSWINSZ: u32 = 0x5414;
        const TCFLSH: u32 = 0x540b;
        const TCXONC: u32 = 0x540a;
        const TIOCSCTTY: u32 = 0x540e;
        const TIOCNOTTY: u32 = 0x5422;
        const TIOCGSID: u32 = 0x5429;
        if !matches!(
            req,
            TCGETS | TCSETS
                ..=TCSETSF
                    | TIOCGPGRP
                    | TIOCSPGRP
                    | TIOCGWINSZ
                    | TIOCSWINSZ
                    | TCFLSH
                    | TCXONC
                    | TIOCSCTTY
                    | TIOCNOTTY
                    | TIOCGSID
        ) {
            return None;
        }
        if self.term(t).is_none() {
            return Some(Err(EIO));
        }
        fn tty<S: UserSpace>(me: &mut Linux<S>, t: Term) -> &mut Tty {
            me.term_mut(t).expect("checked")
        }
        Some(match req {
            TCGETS => {
                let b = tty(self, t).termios.encode();
                self.mm(tid).and_then(|m| m.copy_out(arg, &b)).map(|()| Ret::Val(0))
            }
            TCSETS..=TCSETSF => {
                let mut b = [0u8; 36];
                match self.mm(tid).and_then(|m| m.copy_in(arg, &mut b)) {
                    Ok(()) => {
                        let t = tty(self, t);
                        let was_canon = t.termios.lflag & ICANON != 0;
                        t.termios = Termios::decode(&b);
                        if req == TCSETSF {
                            t.ready.clear();
                            t.line.clear();
                        } else if was_canon && t.termios.lflag & ICANON == 0 && !t.line.is_empty() {
                            // Leaving canonical mode hands the partial line over.
                            let line = core::mem::take(&mut t.line);
                            t.ready.push_back(line);
                        }
                        Ok(Ret::Val(0))
                    }
                    Err(e) => Err(e),
                }
            }
            TCFLSH => {
                if arg != 1 {
                    let t = tty(self, t);
                    t.ready.clear();
                    t.line.clear();
                }
                Ok(Ret::Val(0))
            }
            TCXONC => Ok(Ret::Val(0)),
            TIOCSCTTY => self.set_ctty(pid, t).map(|()| Ret::Val(0)),
            TIOCNOTTY => {
                let p = self.procs.get_mut(&pid);
                match p {
                    Some(p) if p.ctty == ctty_of(t) => {
                        p.ctty = Ctty::None;
                        Ok(Ret::Val(0))
                    }
                    _ => Err(ENOTTY),
                }
            }
            TIOCGSID => {
                let sid = self.procs.values().find(|p| p.ctty == ctty_of(t) && p.zombie.is_none()).map(|p| p.sid);
                match sid {
                    Some(s) => self.mm(tid).and_then(|m| m.write_u32(arg, s as u32)).map(|()| Ret::Val(0)),
                    None => Err(ENOTTY),
                }
            }
            TIOCGWINSZ => {
                let w = tty(self, t).winsize.encode();
                self.mm(tid).and_then(|m| m.copy_out(arg, &w)).map(|()| Ret::Val(0))
            }
            TIOCSWINSZ => {
                let mut b = [0u8; 8];
                match self.mm(tid).and_then(|m| m.copy_in(arg, &mut b)) {
                    Ok(()) => {
                        tty(self, t).winsize = Winsize::decode(&b);
                        Ok(Ret::Val(0))
                    }
                    Err(e) => Err(e),
                }
            }
            TIOCGPGRP => {
                let fg = tty(self, t).fg;
                let fg = if fg > 0 { fg } else { pid };
                self.mm(tid).and_then(|m| m.write_u32(arg, fg as u32)).map(|()| Ret::Val(0))
            }
            TIOCSPGRP => match self.mm(tid).and_then(|m| m.read_u32(arg)) {
                Ok(g) if self.procs.contains_key(&(g as Id)) => {
                    tty(self, t).fg = g as Id;
                    Ok(Ret::Val(0))
                }
                Ok(_) => Err(EPERM),
                Err(e) => Err(e),
            },
            _ => unreachable!("filtered above"),
        })
    }

    // ---- sessions and the controlling terminal ---------------------------------

    /// `setsid`: process `pid` leads a new session with no controlling
    /// terminal. `EPERM` if it already leads one (every process leads its
    /// own process group here, so Linux's group-leader rule cannot apply).
    pub(crate) fn setsid(&mut self, pid: Id) -> Result<Id, Errno> {
        let p = self.procs.get_mut(&pid).ok_or(ESRCH)?;
        if p.sid == pid {
            return Err(EPERM);
        }
        p.sid = pid;
        p.ctty = Ctty::None;
        Ok(pid)
    }

    /// `getsid(who)` (0: the caller).
    pub(crate) fn getsid(&self, pid: Id, who: Id) -> Result<Id, Errno> {
        let target = if who == 0 { pid } else { who };
        self.procs.get(&target).filter(|p| p.zombie.is_none()).map(|p| p.sid).ok_or(ESRCH)
    }

    /// `TIOCSCTTY`: terminal `t` becomes the controlling terminal of the
    /// session `pid` leads (it must lead one with none yet, and `t` must be
    /// no other session's).
    fn set_ctty(&mut self, pid: Id, t: Term) -> Result<(), Errno> {
        let p = self.procs.get(&pid).ok_or(ESRCH)?;
        let want = ctty_of(t);
        if p.sid != pid {
            return Err(EPERM);
        }
        if p.ctty == want {
            return Ok(());
        }
        if p.ctty != Ctty::None {
            return Err(EPERM);
        }
        if !self.attach_ctty(pid, t) {
            return Err(EPERM);
        }
        Ok(())
    }

    /// Make `t` the controlling terminal of session leader `pid` if it has
    /// none and `t` belongs to no other session; `pid` becomes the
    /// foreground group. Whether it did.
    pub(crate) fn attach_ctty(&mut self, pid: Id, t: Term) -> bool {
        let Some(p) = self.procs.get(&pid) else { return false };
        if p.sid != pid || p.ctty != Ctty::None {
            return false;
        }
        match t {
            Term::Console => {}
            Term::Pty(n) => {
                let Some(pair) = self.ptys.pairs.get_mut(&n) else { return false };
                if pair.session != 0 {
                    return false;
                }
                pair.session = pid;
                pair.tty.fg = pid;
            }
        }
        self.procs.get_mut(&pid).expect("checked").ctty = ctty_of(t);
        true
    }

    /// Session leader `pid` is gone: its session loses pty `n` as its
    /// controlling terminal (the pair stays for whoever holds it open).
    pub(crate) fn session_gone(&mut self, pid: Id) {
        let Some(p) = self.procs.get(&pid) else { return };
        let Ctty::Pty(n) = p.ctty else { return };
        if p.sid != pid {
            return;
        }
        self.detach_ctty(n);
    }

    /// Pty `n` stops being anyone's controlling terminal.
    pub(crate) fn detach_ctty(&mut self, n: u32) {
        if let Some(pair) = self.ptys.pairs.get_mut(&n) {
            pair.session = 0;
            pair.tty.fg = 0;
        }
        for p in self.procs.values_mut() {
            if p.ctty == Ctty::Pty(n) {
                p.ctty = Ctty::None;
            }
        }
    }
}

fn ctty_of(t: Term) -> Ctty {
    match t {
        Term::Console => Ctty::Console,
        Term::Pty(n) => Ctty::Pty(n),
    }
}
