//! The console terminal's keymap for keys that type no character (issue
//! #34): the cursor keys, Home/End, Insert/Delete, PgUp/PgDn and F1-F12
//! type the escape sequences Linux's console (the VT `defkeymap`) types,
//! and Alt+key types `ESC` and the key (Linux's "meta sends escape"):
//!
//! | key            | sequence                    | key  | sequence     |
//! |----------------|-----------------------------|------|--------------|
//! | Up/Down/Right/Left | `ESC [ A`..`D` (`ESC O A`..`D` in cursor-key mode) | F1-F5 | `ESC [ [ A`..`E` |
//! | Home / End     | `ESC [ 1 ~` / `ESC [ 4 ~`    | F6-F8 | `ESC [ 17 ~`..`19 ~` |
//! | Insert / Delete| `ESC [ 2 ~` / `ESC [ 3 ~`    | F9, F10 | `ESC [ 20 ~`, `21 ~` |
//! | PgUp / PgDn    | `ESC [ 5 ~` / `ESC [ 6 ~`    | F11, F12 | `ESC [ 23 ~`, `24 ~` |
//!
//! Cursor-key (application) mode is DECCKM: a program writes `ESC [ ? 1 h`
//! to the console to turn it on and `ESC [ ? 1 l` (or a reset, `ESC c`) to
//! turn it off; [`OutScan`] follows the console's output for it, across
//! writes. The bytes go through the console's line discipline like typed
//! text: in canonical mode a sequence lands inside the line (its `ESC`
//! echoed as `^[` with `ECHOCTL`), in raw mode a reader gets it at once.
//! Pseudo-terminals are not involved: their master (a terminal emulator)
//! types its own sequences.

use alloc::vec::Vec;

use crate::linux::{Host, Linux};
use crate::mm::UserSpace;

/// A key press for the console terminal (the kernel's USB input).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TtyKey {
    /// A character key: its byte, and whether Alt was held.
    Text { byte: u8, alt: bool },
    /// A key typing no character: its Linux key code.
    Key(u16),
}

/// Linux key codes with a sequence.
#[allow(missing_docs)]
pub mod key {
    pub const F1: u16 = 59;
    pub const F10: u16 = 68;
    pub const F11: u16 = 87;
    pub const F12: u16 = 88;
    pub const HOME: u16 = 102;
    pub const UP: u16 = 103;
    pub const PAGEUP: u16 = 104;
    pub const LEFT: u16 = 105;
    pub const RIGHT: u16 = 106;
    pub const END: u16 = 107;
    pub const DOWN: u16 = 108;
    pub const PAGEDOWN: u16 = 109;
    pub const INSERT: u16 = 110;
    pub const DELETE: u16 = 111;
}

/// The sequence key `code` types (`app`: cursor-key mode on).
pub fn sequence(code: u16, app: bool) -> Option<&'static [u8]> {
    const F: [&[u8]; 12] = [
        b"\x1b[[A",
        b"\x1b[[B",
        b"\x1b[[C",
        b"\x1b[[D",
        b"\x1b[[E",
        b"\x1b[17~",
        b"\x1b[18~",
        b"\x1b[19~",
        b"\x1b[20~",
        b"\x1b[21~",
        b"\x1b[23~",
        b"\x1b[24~",
    ];
    let cursor = |c: u8| -> &'static [u8] {
        match (c, app) {
            (b'A', false) => b"\x1b[A",
            (b'B', false) => b"\x1b[B",
            (b'C', false) => b"\x1b[C",
            (b'D', false) => b"\x1b[D",
            (b'A', true) => b"\x1bOA",
            (b'B', true) => b"\x1bOB",
            (b'C', true) => b"\x1bOC",
            _ => b"\x1bOD",
        }
    };
    Some(match code {
        key::UP => cursor(b'A'),
        key::DOWN => cursor(b'B'),
        key::RIGHT => cursor(b'C'),
        key::LEFT => cursor(b'D'),
        key::HOME => b"\x1b[1~",
        key::INSERT => b"\x1b[2~",
        key::DELETE => b"\x1b[3~",
        key::END => b"\x1b[4~",
        key::PAGEUP => b"\x1b[5~",
        key::PAGEDOWN => b"\x1b[6~",
        key::F1..=key::F10 => F[usize::from(code - key::F1)],
        key::F11 => F[10],
        key::F12 => F[11],
        _ => return None,
    })
}

/// The bytes `keys` type (`app`: cursor-key mode on).
pub fn typed(keys: &[TtyKey], app: bool) -> Vec<u8> {
    let mut out = Vec::new();
    for &k in keys {
        match k {
            TtyKey::Text { byte, alt } => {
                if alt {
                    out.push(0x1b);
                }
                out.push(byte);
            }
            TtyKey::Key(code) => out.extend_from_slice(sequence(code, app).unwrap_or_default()),
        }
    }
    out
}

/// Follows the console's output for DECCKM (`ESC [ ? 1 h` / `l`, possibly
/// among other private modes: `ESC [ ? 1 ; 25 h`) and the full reset
/// `ESC c`, across writes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OutScan {
    state: Scan,
    /// The private-mode parameter being read, and whether 1 was among them.
    param: u16,
    one: bool,
    /// Cursor-key mode.
    pub app_cursor: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Scan {
    #[default]
    Ground,
    Esc,
    Csi,
    Private,
    /// Some other control sequence: skipped to its final byte.
    Other,
}

impl OutScan {
    /// Follow `bytes` written to the console.
    pub fn feed(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.state = match (self.state, b) {
                (_, 0x1b) => Scan::Esc,
                (Scan::Ground, _) => Scan::Ground,
                (Scan::Esc, b'[') => Scan::Csi,
                (Scan::Esc, b'c') => {
                    self.app_cursor = false;
                    Scan::Ground
                }
                (Scan::Esc, _) => Scan::Ground,
                (Scan::Csi, b'?') => {
                    (self.param, self.one) = (0, false);
                    Scan::Private
                }
                (Scan::Private, b'0'..=b'9') => {
                    self.param = self.param.saturating_mul(10).saturating_add(u16::from(b - b'0'));
                    Scan::Private
                }
                (Scan::Private, b';') => {
                    self.one |= self.param == 1;
                    self.param = 0;
                    Scan::Private
                }
                (Scan::Private, b'h' | b'l') => {
                    if self.one || self.param == 1 {
                        self.app_cursor = b == b'h';
                    }
                    Scan::Ground
                }
                (Scan::Csi | Scan::Private | Scan::Other, 0x40..=0x7e) => Scan::Ground,
                (Scan::Csi | Scan::Private | Scan::Other, _) => Scan::Other,
            };
        }
    }
}

impl<S: UserSpace> Linux<S> {
    /// Key presses for the console terminal: their bytes (sequences in
    /// the current cursor-key mode, `ESC` before an Alt+key) go through
    /// [`Linux::tty_input`].
    pub fn tty_keys<H: Host<Space = S>>(&mut self, host: &mut H, keys: &[TtyKey]) {
        let bytes = typed(keys, self.input.out.app_cursor);
        if !bytes.is_empty() {
            self.tty_input(host, &bytes);
        }
    }

    /// Whether the console is in cursor-key (application) mode.
    pub fn console_app_cursor(&self) -> bool {
        self.input.out.app_cursor
    }
}
