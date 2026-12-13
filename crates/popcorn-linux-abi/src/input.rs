//! Human input: evdev nodes and the console terminal.
//!
//! * **evdev** (`/dev/input/event0`: keyboard, `/dev/input/event1`: mouse;
//!   char 13:64 and 13:65): every open description has its own queue of
//!   24-byte `struct input_event` records (at most [`QUEUE`]; on overflow
//!   the queue is replaced by one `SYN_DROPPED`, as Linux does). Reads
//!   return whole events (`EINVAL` for a buffer smaller than one), block
//!   unless `O_NONBLOCK`, and `poll`/`epoll` report `IN` while events are
//!   queued. Ioctls: `EVIOCGVERSION`, `EVIOCGID`, `EVIOCGNAME`,
//!   `EVIOCGPHYS`, `EVIOCGUNIQ`, `EVIOCGPROP`, `EVIOCGBIT` (event types,
//!   keys, relative axes, LEDs...), `EVIOCGKEY` (keys held now),
//!   `EVIOCGRAB` (one grabbing description gets the device's events
//!   exclusively) and `EVIOCSCLOCKID`. Opening needs READ on the process's
//!   `Object::Input` capability. While a description grabs the keyboard,
//!   typed text does not reach the console terminal either (as on Linux,
//!   where a grabbed device no longer feeds the VT): no line, no echo, no
//!   `^C`. Starting the grab discards a half-typed line; the terminal gets
//!   text again once the grab is released or its description closes
//!   (including when its process dies).
//! * **The console terminal** (stdin of every process, `/dev/tty`,
//!   `/dev/console`): keyboard text (ASCII / UTF-8 from the USB keyboard)
//!   goes through a small line discipline. Canonical mode (the default)
//!   edits a line (erase, kill, `^D` end of file), echoes it (control
//!   characters as `^X` with `ECHOCTL`, on by default) and hands it
//!   to readers when Enter is pressed; non-canonical mode hands every byte
//!   over at once. `^C` (with `ISIG`) ends the foreground process group's
//!   processes with `SIGINT` (unless they ignore it). `TCGETS` and the
//!   `TCSETS*` family store and return the termios; `TIOCGPGRP` /
//!   `TIOCSPGRP` name the foreground group. `TIOCGWINSZ` reports the
//!   framebuffer console's grid ([`Linux::set_console_size`]; 80x25 on a
//!   serial-only boot) and `TIOCSWINSZ` overrides it (no `SIGWINCH`: the
//!   personality has no signal handlers, and its default is to ignore it).
//!   With no keyboard attached
//!   ([`Linux::attach_tty`] never called) stdin reads as end of file, as it
//!   always did.
//!
//! The kernel feeds both ([`Linux::input_event`], [`Linux::tty_input`]) and
//! never while a sealed enclave session holds the input focus (the
//! attestation service's rule: sealed input reaches only the enclave).

use alloc::collections::{BTreeSet, VecDeque};
use alloc::vec::Vec;

use popcorn_agent::Object;
use popcorn_cap::Rights;

use crate::errno::*;
use crate::files::ev;
use crate::linux::{Host, Id, Linux, Obj, Ret, SysResult};
use crate::mm::UserSpace;

/// Events one description queues.
pub const QUEUE: usize = 1024;
/// Bytes the terminal holds (typed but unread).
pub const TTY_BUF: usize = 4096;
/// `sizeof(struct input_event)` on x86-64.
pub const EVENT: usize = 24;

/// The keyboard device.
pub const KEYBOARD: u8 = 0;
/// The mouse device.
pub const MOUSE: u8 = 1;

/// Event types and codes used here.
#[allow(missing_docs)]
pub mod code {
    pub const EV_SYN: u16 = 0;
    pub const EV_KEY: u16 = 1;
    pub const EV_REL: u16 = 2;
    pub const EV_MSC: u16 = 4;
    pub const EV_LED: u16 = 0x11;
    pub const EV_REP: u16 = 0x14;
    pub const SYN_REPORT: u16 = 0;
    pub const SYN_DROPPED: u16 = 3;
    pub const REL_X: u16 = 0;
    pub const REL_Y: u16 = 1;
    pub const REL_WHEEL: u16 = 8;
    pub const BTN_LEFT: u16 = 0x110;
    pub const BTN_RIGHT: u16 = 0x111;
    pub const BTN_MIDDLE: u16 = 0x112;
    pub const KEY_MAX: u16 = 0x2ff;
}

/// One open evdev description.
#[derive(Debug)]
pub(crate) struct Reader {
    pub(crate) dev: u8,
    queue: VecDeque<[u8; EVENT]>,
    waiters: BTreeSet<Id>,
    /// `EVIOCSCLOCKID`: monotonic timestamps instead of realtime.
    monotonic: bool,
}

impl Reader {
    fn new(dev: u8) -> Self {
        Self { dev, queue: VecDeque::new(), waiters: BTreeSet::new(), monotonic: false }
    }
}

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
const ISIG: u32 = 0x1;
const ICANON: u32 = 0x2;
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
        Self { iflag: ICRNL | 0x400, oflag: 0x5, cflag: 0xbf, lflag: 0x8a3b, line: 0, cc }
    }
}

impl Termios {
    fn encode(&self) -> [u8; 36] {
        let mut b = [0u8; 36];
        for (i, v) in [self.iflag, self.oflag, self.cflag, self.lflag].into_iter().enumerate() {
            b[4 * i..4 * i + 4].copy_from_slice(&v.to_le_bytes());
        }
        b[16] = self.line;
        b[17..36].copy_from_slice(&self.cc);
        b
    }
    fn decode(b: &[u8; 36]) -> Self {
        let w = |i: usize| u32::from_le_bytes(b[4 * i..4 * i + 4].try_into().expect("4"));
        let mut cc = [0u8; 19];
        cc.copy_from_slice(&b[17..36]);
        Self { iflag: w(0), oflag: w(1), cflag: w(2), lflag: w(3), line: b[16], cc }
    }
}

/// The console terminal's line discipline.
#[derive(Debug, Default)]
pub(crate) struct Tty {
    attached: bool,
    termios: Termios,
    /// The line being edited (canonical mode).
    line: Vec<u8>,
    /// Completed input: lines (canonical) or bytes (raw); an empty chunk is
    /// an end-of-file mark (`^D` on an empty line).
    ready: VecDeque<Vec<u8>>,
    waiters: BTreeSet<Id>,
    /// Foreground process group (0: none set; then `^C` reaches nobody).
    fg: Id,
    /// `struct winsize`: rows, columns, width and height in pixels.
    winsize: Winsize,
}

/// The terminal's `struct winsize`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Winsize {
    rows: u16,
    cols: u16,
    xpixel: u16,
    ypixel: u16,
}

impl Default for Winsize {
    /// 80x25 with no pixel size: a serial-only boot.
    fn default() -> Self {
        Self { rows: 25, cols: 80, xpixel: 0, ypixel: 0 }
    }
}

impl Winsize {
    fn encode(self) -> [u8; 8] {
        let mut w = [0u8; 8];
        for (i, v) in [self.rows, self.cols, self.xpixel, self.ypixel].into_iter().enumerate() {
            w[2 * i..2 * i + 2].copy_from_slice(&v.to_le_bytes());
        }
        w
    }

    fn decode(b: &[u8; 8]) -> Self {
        let h = |i: usize| u16::from_le_bytes([b[2 * i], b[2 * i + 1]]);
        Self { rows: h(0), cols: h(1), xpixel: h(2), ypixel: h(3) }
    }
}

impl Tty {
    fn held(&self) -> usize {
        self.line.len() + self.ready.iter().map(Vec::len).sum::<usize>()
    }
}

/// Input devices and the terminal.
#[derive(Debug, Default)]
pub struct InputState {
    pub(crate) tty: Tty,
    /// Keys held now, per device (`EVIOCGKEY`).
    keys: [[u64; 12]; 2],
    /// The description grabbing each device (`EVIOCGRAB`).
    grab: [Option<u64>; 2],
}

fn set_bits(out: &mut [u8], bits: impl IntoIterator<Item = u16>) {
    for b in bits {
        if let Some(x) = out.get_mut(usize::from(b / 8)) {
            *x |= 1 << (b % 8);
        }
    }
}

/// `EVIOCGBIT(ev, len)` of device `dev`.
fn capabilities(dev: u8, ty: u16) -> Vec<u8> {
    use code::*;
    let mut b = alloc::vec![0u8; usize::from(KEY_MAX / 8 + 1)];
    match (dev, ty) {
        (KEYBOARD, 0) => set_bits(&mut b, [EV_SYN, EV_KEY, EV_MSC, EV_LED, EV_REP]),
        (MOUSE, 0) => set_bits(&mut b, [EV_SYN, EV_KEY, EV_REL]),
        (KEYBOARD, EV_KEY) => set_bits(&mut b, 1..=248),
        (MOUSE, EV_KEY) => set_bits(&mut b, [BTN_LEFT, BTN_RIGHT, BTN_MIDDLE]),
        (MOUSE, EV_REL) => set_bits(&mut b, [REL_X, REL_Y, REL_WHEEL]),
        (KEYBOARD, EV_MSC) => set_bits(&mut b, [4]), // MSC_SCAN
        (KEYBOARD, EV_LED) => set_bits(&mut b, [0, 1, 2]),
        (KEYBOARD, EV_REP) => set_bits(&mut b, [0, 1]),
        _ => {}
    }
    b
}

fn name(dev: u8) -> &'static [u8] {
    if dev == KEYBOARD { b"Popcorn USB HID Keyboard\0" } else { b"Popcorn USB HID Mouse\0" }
}

/// Encode an `input_event`.
fn encode(ns: u64, ty: u16, code: u16, value: i32) -> [u8; EVENT] {
    let mut e = [0u8; EVENT];
    e[0..8].copy_from_slice(&(ns / 1_000_000_000).to_le_bytes());
    e[8..16].copy_from_slice(&((ns % 1_000_000_000) / 1000).to_le_bytes());
    e[16..18].copy_from_slice(&ty.to_le_bytes());
    e[18..20].copy_from_slice(&code.to_le_bytes());
    e[20..24].copy_from_slice(&value.to_le_bytes());
    e
}

impl<S: UserSpace> Linux<S> {
    // ---- kernel side -------------------------------------------------------

    /// A keyboard is attached: stdin now reads typed text (until then it is
    /// at end of file).
    pub fn attach_tty(&mut self) {
        self.input.tty.attached = true;
    }

    /// Whether a keyboard feeds the terminal.
    pub fn tty_attached(&self) -> bool {
        self.input.tty.attached
    }

    /// Whether a description grabs the keyboard (`EVIOCGRAB` on
    /// `/dev/input/event0`): typed text is then the grabber's alone.
    pub fn keyboard_grabbed(&self) -> bool {
        self.input.grab[usize::from(KEYBOARD)].is_some()
    }

    /// The console's grid (the framebuffer console's rows and columns and
    /// their size in pixels), reported by `TIOCGWINSZ` until a program sets
    /// another with `TIOCSWINSZ`. Never called on a serial-only boot: 80x25.
    pub fn set_console_size(&mut self, rows: u16, cols: u16, xpixel: u16, ypixel: u16) {
        self.input.tty.winsize = Winsize { rows, cols, xpixel, ypixel };
    }

    /// One evdev event of device `dev` ([`KEYBOARD`] or [`MOUSE`]),
    /// broadcast to its readers (or only its grabber). Callers end a report
    /// with `EV_SYN/SYN_REPORT`.
    pub fn input_event<H: Host<Space = S>>(&mut self, host: &mut H, dev: u8, ty: u16, code: u16, value: i32) {
        if dev > MOUSE {
            return;
        }
        if ty == code::EV_KEY && code <= code::KEY_MAX {
            let (w, b) = (usize::from(code / 64), code % 64);
            let k = &mut self.input.keys[usize::from(dev)][w];
            if value == 0 {
                *k &= !(1 << b);
            } else {
                *k |= 1 << b;
            }
        }
        let (real, mono) = (host.realtime_ns(), host.now_ns());
        let grab = self.input.grab[usize::from(dev)];
        let mut woken = Vec::new();
        for (id, f) in self.files.iter_mut() {
            let Obj::Input(r) = &mut f.obj else { continue };
            if r.dev != dev || grab.is_some_and(|g| g != *id) {
                continue;
            }
            if r.queue.len() >= QUEUE {
                r.queue.clear();
                r.queue.push_back(encode(if r.monotonic { mono } else { real }, 0, code::SYN_DROPPED, 0));
            } else {
                r.queue.push_back(encode(if r.monotonic { mono } else { real }, ty, code, value));
            }
            woken.extend(core::mem::take(&mut r.waiters));
        }
        self.wake_all(woken);
    }

    /// Typed text (UTF-8) for the console terminal. Dropped while a
    /// description grabs the keyboard ([`Linux::keyboard_grabbed`]): the
    /// grabber reads it from evdev, and it must neither collect in the
    /// terminal's line nor signal the terminal's foreground group.
    pub fn tty_input<H: Host<Space = S>>(&mut self, host: &mut H, bytes: &[u8]) {
        if self.keyboard_grabbed() {
            return;
        }
        let mut echo = Vec::new();
        let mut interrupt = false;
        {
            let t = &mut self.input.tty;
            let tm = t.termios;
            for &b0 in bytes {
                let b = if b0 == b'\r' && tm.iflag & ICRNL != 0 { b'\n' } else { b0 };
                if tm.lflag & ISIG != 0 && b == tm.cc[VINTR] && b != 0 {
                    t.line.clear();
                    interrupt = true;
                    if tm.lflag & ECHO != 0 {
                        echo.extend_from_slice(b"^C\n");
                    }
                    continue;
                }
                if t.held() >= TTY_BUF && b != b'\n' {
                    continue; // full: drop (Linux beeps)
                }
                if tm.lflag & ICANON == 0 {
                    match t.ready.back_mut() {
                        Some(last) if !last.is_empty() => last.push(b),
                        _ => t.ready.push_back(alloc::vec![b]),
                    }
                    if tm.lflag & ECHO != 0 {
                        echo_byte(&mut echo, tm.lflag, b);
                    }
                    continue;
                }
                if b == tm.cc[VERASE] || b == 8 {
                    // Erase one character (a whole UTF-8 sequence).
                    while let Some(c) = t.line.pop() {
                        if c & 0xc0 != 0x80 {
                            break;
                        }
                    }
                    if tm.lflag & ECHOE != 0 {
                        echo.extend_from_slice(b"\x08 \x08");
                    }
                } else if b == tm.cc[VKILL] {
                    t.line.clear();
                    if tm.lflag & ECHO != 0 {
                        echo.push(b'\n');
                    }
                } else if b == tm.cc[VEOF] {
                    // ^D: hand over the line as it is; on an empty line, EOF.
                    let line = core::mem::take(&mut t.line);
                    t.ready.push_back(line);
                } else if b == b'\n' {
                    let mut line = core::mem::take(&mut t.line);
                    line.push(b'\n');
                    t.ready.push_back(line);
                    if tm.lflag & ECHO != 0 {
                        echo.push(b'\n');
                    }
                } else {
                    t.line.push(b);
                    if tm.lflag & ECHO != 0 {
                        echo_byte(&mut echo, tm.lflag, b);
                    }
                }
            }
        }
        if !echo.is_empty() {
            host.console(&echo);
        }
        // Readers wake once there is something to read (a whole line in
        // canonical mode).
        if !self.input.tty.ready.is_empty() {
            let w: Vec<Id> = core::mem::take(&mut self.input.tty.waiters).into_iter().collect();
            self.wake_all(w);
        }
        if interrupt {
            self.interrupt_fg(host);
        }
    }

    /// `^C`: end the foreground group's processes with `SIGINT` (those that
    /// ignore it stay).
    fn interrupt_fg<H: Host<Space = S>>(&mut self, host: &mut H) {
        let fg = self.input.tty.fg;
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

    // ---- process side --------------------------------------------------------

    /// `open("/dev/input/eventN")`.
    pub(crate) fn open_input<H: Host<Space = S>>(&mut self, host: &mut H, pid: Id, dev: u8) -> Result<Obj, Errno> {
        let p = self.procs.get(&pid).ok_or(ESRCH)?;
        let (agent, cap) = (p.agent, p.input.ok_or(ENODEV)?);
        match host.registry(|r| r.lookup(agent, cap, Rights::READ)) {
            Ok(Object::Input(_)) => Ok(Obj::Input(Reader::new(dev))),
            _ => Err(EACCES),
        }
    }

    /// Read whole events. `Ok(None)`: would block (waiter registered).
    pub(crate) fn input_read(&mut self, tid: Id, file: u64, iov: &[(u64, usize)]) -> Result<Option<usize>, Errno> {
        let room = iov.iter().fold(0usize, |a, v| a.saturating_add(v.1));
        if room < EVENT {
            return Err(EINVAL);
        }
        let f = self.files.get_mut(&file).ok_or(EBADF)?;
        let nonblock = f.flags & crate::files::o::NONBLOCK != 0;
        let Obj::Input(r) = &mut f.obj else { return Err(EBADF) };
        if r.queue.is_empty() {
            if nonblock {
                return Err(EAGAIN);
            }
            r.waiters.insert(tid);
            return Ok(None);
        }
        let n = (room / EVENT).min(r.queue.len());
        let data: Vec<u8> = r.queue.iter().take(n).flatten().copied().collect();
        let k = self.scatter(tid, iov, &data)? / EVENT;
        if let Some(Obj::Input(r)) = self.files.get_mut(&file).map(|f| &mut f.obj) {
            r.queue.drain(..k);
        }
        Ok(Some(k * EVENT))
    }

    pub(crate) fn input_readiness(&self, file: u64) -> u32 {
        match self.files.get(&file).map(|f| &f.obj) {
            Some(Obj::Input(r)) if !r.queue.is_empty() => ev::IN,
            Some(Obj::Input(_)) => 0,
            _ => ev::NVAL,
        }
    }

    pub(crate) fn input_wait(&mut self, tid: Id, file: u64) {
        if let Some(Obj::Input(r)) = self.files.get_mut(&file).map(|f| &mut f.obj) {
            r.waiters.insert(tid);
        }
    }

    /// An evdev description closed: release a grab it held.
    pub(crate) fn input_closed(&mut self, file: u64) {
        for g in &mut self.input.grab {
            if *g == Some(file) {
                *g = None;
            }
        }
    }

    /// evdev ioctls.
    pub(crate) fn input_ioctl(&mut self, tid: Id, file: u64, req: u32, arg: u64) -> SysResult {
        let Some(Obj::Input(r)) = self.files.get(&file).map(|f| &f.obj) else { return Err(EBADF) };
        let dev = r.dev;
        let (dir, ty, nr, size) = (req >> 30, (req >> 8) & 0xff, req & 0xff, ((req >> 16) & 0x3fff) as usize);
        if ty != u32::from(b'E') {
            return Err(ENOTTY);
        }
        let put = |me: &mut Self, data: &[u8]| -> SysResult {
            let k = data.len().min(size);
            me.mm(tid)?.copy_out(arg, &data[..k])?;
            Ok(Ret::Val(k as i64))
        };
        match (dir, nr) {
            (2, 0x01) => {
                self.mm(tid)?.write_u32(arg, 0x0001_0001)?; // EVIOCGVERSION
                Ok(Ret::Val(0))
            }
            (2, 0x02) => {
                // EVIOCGID: bustype USB, vendor, product, version.
                let mut b = [0u8; 8];
                b[0..2].copy_from_slice(&3u16.to_le_bytes());
                b[2..4].copy_from_slice(&0x1d6bu16.to_le_bytes());
                b[4..6].copy_from_slice(&(0x0100 + u16::from(dev)).to_le_bytes());
                b[6..8].copy_from_slice(&1u16.to_le_bytes());
                self.mm(tid)?.copy_out(arg, &b)?;
                Ok(Ret::Val(0))
            }
            (2, 0x06) => put(self, name(dev)), // EVIOCGNAME
            (2, 0x07) => put(self, if dev == KEYBOARD { b"usb-0/input0\0" } else { b"usb-0/input1\0" }), // PHYS
            (2, 0x08) => put(self, b"\0"),     // EVIOCGUNIQ
            (2, 0x09) => put(self, &[0u8; 4]), // EVIOCGPROP
            (2, 0x18) => {
                // EVIOCGKEY
                let keys = self.input.keys[usize::from(dev)];
                let b: Vec<u8> = keys.iter().flat_map(|w| w.to_le_bytes()).collect();
                put(self, &b)
            }
            (2, 0x19..=0x1b) => put(self, &[0u8; 8]), // EVIOCGLED / GSND / GSW
            (2, 0x20..=0x3f) => put(self, &capabilities(dev, (nr - 0x20) as u16)), // EVIOCGBIT
            (1, 0x90) => {
                // EVIOCGRAB
                let on = arg != 0;
                let g = &mut self.input.grab[usize::from(dev)];
                match (on, *g) {
                    (true, Some(o)) if o != file => Err(EBUSY),
                    (true, g0) => {
                        *g = Some(file);
                        if dev == KEYBOARD && g0.is_none() {
                            // Text typed just before the grab must not run
                            // later: drop the half-typed line.
                            self.input.tty.line.clear();
                        }
                        Ok(Ret::Val(0))
                    }
                    (false, Some(o)) if o == file => {
                        *g = None;
                        Ok(Ret::Val(0))
                    }
                    (false, _) => Err(EINVAL),
                }
            }
            (1, 0xa0) => {
                // EVIOCSCLOCKID
                let id = self.mm(tid)?.read_u32(arg)?;
                if !matches!(id, 0 | 1 | 7) {
                    return Err(EINVAL);
                }
                if let Some(Obj::Input(r)) = self.files.get_mut(&file).map(|f| &mut f.obj) {
                    r.monotonic = id != 0;
                }
                Ok(Ret::Val(0))
            }
            _ => Err(EINVAL),
        }
    }

    // ---- the terminal ----------------------------------------------------------

    /// Read typed input from the terminal. `Ok(None)`: would block.
    pub(crate) fn tty_read(&mut self, tid: Id, iov: &[(u64, usize)], nonblock: bool) -> Result<Option<usize>, Errno> {
        let room = iov.iter().fold(0usize, |a, v| a.saturating_add(v.1));
        let t = &mut self.input.tty;
        if !t.attached || room == 0 {
            return Ok(Some(0));
        }
        let Some(front) = t.ready.front() else {
            if nonblock {
                return Err(EAGAIN);
            }
            t.waiters.insert(tid);
            return Ok(None);
        };
        if front.is_empty() {
            t.ready.pop_front(); // end of file, once
            return Ok(Some(0));
        }
        let k = front.len().min(room);
        let data = front[..k].to_vec();
        let n = self.scatter(tid, iov, &data)?;
        let t = &mut self.input.tty;
        if let Some(front) = t.ready.front_mut() {
            front.drain(..n);
            if front.is_empty() {
                t.ready.pop_front();
            }
        }
        Ok(Some(n))
    }

    pub(crate) fn tty_readiness(&self) -> u32 {
        let t = &self.input.tty;
        if !t.attached || !t.ready.is_empty() { ev::IN | ev::OUT } else { ev::OUT }
    }

    pub(crate) fn tty_wait(&mut self, tid: Id) {
        self.input.tty.waiters.insert(tid);
    }

    /// Bytes ready to read (`FIONREAD`).
    pub(crate) fn tty_pending(&self) -> usize {
        self.input.tty.ready.iter().map(Vec::len).sum()
    }

    /// Terminal ioctls (`None`: not a terminal request).
    pub(crate) fn tty_ioctl(&mut self, tid: Id, pid: Id, req: u32, arg: u64) -> Option<SysResult> {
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
        Some(match req {
            TCGETS => {
                let mut t = [0u8; 60];
                t[..36].copy_from_slice(&self.input.tty.termios.encode());
                self.mm(tid).and_then(|m| m.copy_out(arg, &t[..36])).map(|()| Ret::Val(0))
            }
            TCSETS..=TCSETSF => {
                let mut b = [0u8; 36];
                match self.mm(tid).and_then(|m| m.copy_in(arg, &mut b)) {
                    Ok(()) => {
                        let t = &mut self.input.tty;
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
                    self.input.tty.ready.clear();
                    self.input.tty.line.clear();
                }
                Ok(Ret::Val(0))
            }
            TCXONC | TIOCSCTTY => Ok(Ret::Val(0)),
            TIOCGWINSZ => {
                let w = self.input.tty.winsize.encode();
                self.mm(tid).and_then(|m| m.copy_out(arg, &w)).map(|()| Ret::Val(0))
            }
            TIOCSWINSZ => {
                let mut b = [0u8; 8];
                match self.mm(tid).and_then(|m| m.copy_in(arg, &mut b)) {
                    Ok(()) => {
                        self.input.tty.winsize = Winsize::decode(&b);
                        Ok(Ret::Val(0))
                    }
                    Err(e) => Err(e),
                }
            }
            TIOCGPGRP => {
                let fg = if self.input.tty.fg > 0 { self.input.tty.fg } else { pid };
                self.mm(tid).and_then(|m| m.write_u32(arg, fg as u32)).map(|()| Ret::Val(0))
            }
            TIOCSPGRP => match self.mm(tid).and_then(|m| m.read_u32(arg)) {
                Ok(g) if self.procs.contains_key(&(g as Id)) => {
                    self.input.tty.fg = g as Id;
                    Ok(Ret::Val(0))
                }
                Ok(_) => Err(EPERM),
                Err(e) => Err(e),
            },
            _ => return None,
        })
    }
}
