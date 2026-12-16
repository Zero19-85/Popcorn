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
//! * **The console terminal** (stdin of every process, `/dev/console`, and
//!   `/dev/tty` while it is the controlling terminal): keyboard text (ASCII /
//!   UTF-8 from the USB keyboard) goes through the line discipline of
//!   [`crate::tty`], as pseudo-terminals do ([`crate::pty`]). Canonical mode (the default)
//!   edits a line (erase, kill, `^D` end of file), echoes it (control
//!   characters as `^X` with `ECHOCTL`, on by default) and hands it
//!   to readers when Enter is pressed; non-canonical mode hands every byte
//!   over at once. `^C` / `^\` (with `ISIG`) end the foreground process
//!   group's processes with `SIGINT` / `SIGQUIT` (unless they ignore it). `TCGETS` and the
//!   `TCSETS*` family store and return the termios; `TIOCGPGRP` /
//!   `TIOCSPGRP` name the foreground group. `TIOCGWINSZ` reports the
//!   framebuffer console's grid ([`Linux::set_console_size`]; 80x25 on a
//!   serial-only boot) and `TIOCSWINSZ` overrides it (a new size sends
//!   `SIGWINCH` to the foreground group: [`crate::asig`]).
//!   With no keyboard attached
//!   ([`Linux::attach_tty`] never called) stdin reads as end of file, as it
//!   always did.
//!
//! Keys that type no character (cursor keys, Home/End, Insert/Delete,
//! PgUp/PgDn, F1-F12) and Alt+key type Linux's console sequences
//! ([`crate::keymap`], [`Linux::tty_keys`]).
//!
//! The kernel feeds both ([`Linux::input_event`], [`Linux::tty_keys`]) and
//! never while a sealed enclave session holds the input focus (the
//! attestation service's rule: sealed input reaches only the enclave).

use alloc::collections::VecDeque;
use alloc::vec::Vec;

use cherub_cap::Rights;
use ophanim_agent::Object;

use crate::errno::*;
use crate::files::ev;
use crate::linux::{Host, Id, Linux, Obj, Ret, SysResult};
use crate::mm::UserSpace;
pub use crate::tty::TTY_BUF;
use crate::tty::{Term, Tty, Winsize};
use crate::waitq::{Edge, Waitq};

/// Events one description queues.
pub const QUEUE: usize = 1024;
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
    pub const KEY_ASSISTANT: u16 = 0x247;
    pub const KEY_MAX: u16 = 0x2ff;
}

/// One open evdev description.
#[derive(Debug)]
pub(crate) struct Reader {
    pub(crate) dev: u8,
    queue: VecDeque<[u8; EVENT]>,
    /// Read edges: events queued.
    pub(crate) wq: Waitq,
    /// `EVIOCSCLOCKID`: monotonic timestamps instead of realtime.
    monotonic: bool,
}

impl Reader {
    fn new(dev: u8) -> Self {
        Self { dev, queue: VecDeque::new(), wq: Waitq::default(), monotonic: false }
    }
}

/// Input devices and the terminal.
#[derive(Debug, Default)]
pub struct InputState {
    pub(crate) tty: Tty,
    /// The console's output, followed for cursor-key mode ([`crate::keymap`]).
    pub(crate) out: crate::keymap::OutScan,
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
        // Linux's keyboard range plus KEY_ASSISTANT (0x247), which a USB
        // keyboard's Consumer-page report interface sends.
        (KEYBOARD, EV_KEY) => set_bits(&mut b, (1..=248).chain([KEY_ASSISTANT])),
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
    if dev == KEYBOARD { b"Aetherion USB HID Keyboard\0" } else { b"Aetherion USB HID Mouse\0" }
}

/// An evdev device's name (`EVIOCGNAME` without the NUL; `/sys/class/input`).
pub(crate) fn device_name(dev: u8) -> &'static str {
    let n = name(dev);
    core::str::from_utf8(&n[..n.len() - 1]).unwrap_or("")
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
            woken.extend(r.wq.wake(Edge::Read));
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
        let fed = self.input.tty.feed(bytes, &mut echo, false);
        if !echo.is_empty() {
            host.console(&echo);
        }
        // Readers wake once there is something to read (a whole line in
        // canonical mode).
        if !self.input.tty.ready.is_empty() {
            let w = self.input.tty.wq.wake(Edge::Read);
            self.wake_all(w);
        }
        let fg = self.input.tty.fg;
        for signo in fed.signals() {
            self.signal_group(host, fg, signo);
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
            r.wq.wait(tid);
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
            r.wq.wait(tid);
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
        self.term_read(tid, Term::Console, iov, nonblock)
    }

    pub(crate) fn tty_readiness(&self) -> u32 {
        let t = &self.input.tty;
        if !t.attached || !t.ready.is_empty() { ev::IN | ev::OUT } else { ev::OUT }
    }

    pub(crate) fn tty_wait(&mut self, tid: Id) {
        self.input.tty.wq.wait(tid);
    }

    /// Bytes ready to read (`FIONREAD`).
    pub(crate) fn tty_pending(&self) -> usize {
        self.input.tty.pending()
    }
}
