//! HID boot protocol: keyboard reports diffed into key presses and
//! releases (Linux key codes, the codes `popcorn-attest` batches carry),
//! mouse reports into buttons and relative motion, and the US-layout
//! text typed (for the terminal and the kernel console's echo): printable
//! ASCII, Enter, Backspace, Tab, Esc, and control characters for
//! Ctrl+letter (`^C`, `^D`, `^U`, ...).

use alloc::vec::Vec;

use popcorn_hal::hid::{Device, Kind, RawInput};

/// Linux codes beyond the HID usage table.
pub mod code {
    /// `BTN_LEFT`.
    pub const BTN_LEFT: u16 = 0x110;
    /// `BTN_RIGHT`.
    pub const BTN_RIGHT: u16 = 0x111;
    /// `BTN_MIDDLE`.
    pub const BTN_MIDDLE: u16 = 0x112;
    /// `REL_X`.
    pub const REL_X: u16 = 0;
    /// `REL_Y`.
    pub const REL_Y: u16 = 1;
    /// `REL_WHEEL`.
    pub const REL_WHEEL: u16 = 8;
    /// `KEY_LEFTSHIFT`.
    pub const KEY_LEFTSHIFT: u16 = 42;
    /// `KEY_RIGHTSHIFT`.
    pub const KEY_RIGHTSHIFT: u16 = 54;
    /// `KEY_LEFTMETA`.
    pub const KEY_LEFTMETA: u16 = 125;
    /// `KEY_F13` (keyboard usage 0x68; F14..F24 follow, up to 194).
    pub const KEY_F13: u16 = 183;
    /// `KEY_F23` (usage 0x72: with Left Meta + Left Shift, the "Copilot" key).
    pub const KEY_F23: u16 = 193;
    /// `KEY_F24` (usage 0x73).
    pub const KEY_F24: u16 = 194;
}

/// Linux key codes of the eight modifier bits (LCtrl, LShift, LAlt, LMeta,
/// RCtrl, RShift, RAlt, RMeta).
pub const MODIFIERS: [u16; 8] = [29, 42, 56, 125, 97, 54, 100, 126];

/// Linux's `hid_keyboard` table (`drivers/hid/hid-input.c`): the Linux key
/// code of every keyboard-page (HID usage page 7) usage, with its
/// `KEY_UNKNOWN` entries as 0 (not reported). Beyond the 101-key block it
/// holds Power (0x66 -> 116), KP= (0x67 -> 117), **F13..F24** (0x68..=0x73
/// -> 183..=194; the "Copilot" key is LMeta + LShift + F23), Open, Help,
/// Props, Front, Stop, Again, Undo, Cut, Copy, Paste, Find, Mute,
/// Volume Up/Down, KP-comma, the JIS / Hangul keys, KP ( ), the modifiers
/// (0xe0..=0xe7) and the legacy media usages 0xe8..=0xfb.
#[rustfmt::skip]
const HID_KEYBOARD: [u8; 256] = [
      0,  0,  0,  0, 30, 48, 46, 32, 18, 33, 34, 35, 23, 36, 37, 38,
     50, 49, 24, 25, 16, 19, 31, 20, 22, 47, 17, 45, 21, 44,  2,  3,
      4,  5,  6,  7,  8,  9, 10, 11, 28,  1, 14, 15, 57, 12, 13, 26,
     27, 43, 43, 39, 40, 41, 51, 52, 53, 58, 59, 60, 61, 62, 63, 64,
     65, 66, 67, 68, 87, 88, 99, 70,119,110,102,104,111,107,109,106,
    105,108,103, 69, 98, 55, 74, 78, 96, 79, 80, 81, 75, 76, 77, 71,
     72, 73, 82, 83, 86,127,116,117,183,184,185,186,187,188,189,190,
    191,192,193,194,134,138,130,132,128,129,131,137,133,135,136,113,
    115,114,  0,  0,  0,121,  0, 89, 93,124, 92, 94, 95,  0,  0,  0,
    122,123, 90, 91, 85,  0,  0,  0,  0,  0,  0,  0,111,  0,  0,  0,
      0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,
      0,  0,  0,  0,  0,  0,179,180,  0,  0,  0,  0,  0,  0,  0,  0,
      0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,
      0,  0,  0,  0,  0,  0,  0,  0,111,  0,  0,  0,  0,  0,  0,  0,
     29, 42, 56,125, 97, 54,100,126,164,166,165,163,161,115,114,113,
    150,158,159,128,136,177,178,176,142,152,173,140,  0,  0,  0,  0,
];

/// Linux key code of keyboard usage `u` (HID usage page 7), as Linux's
/// `hid_keyboard` table maps it; 0 when Linux has no key for it.
pub fn linux_key(u: u8) -> u16 {
    u16::from(HID_KEYBOARD[usize::from(u)])
}

/// US-layout character of usage `u` (with shift), for the console echo:
/// printable ASCII, `\n` (Enter), `\x08` (Backspace), `\t`.
pub fn ascii(u: u8, shift: bool) -> Option<u8> {
    const DIGITS: &[u8; 10] = b"1234567890";
    const SHIFTED_DIGITS: &[u8; 10] = b"!@#$%^&*()";
    // 0x2d..=0x38.
    const PUNCT: &[u8; 12] = b"-=[]\\#;'`,./";
    const SHIFTED_PUNCT: &[u8; 12] = b"_+{}|~:\"~<>?";
    Some(match u {
        0x04..=0x1d => {
            let c = b'a' + (u - 0x04);
            if shift { c.to_ascii_uppercase() } else { c }
        }
        0x1e..=0x27 => (if shift { SHIFTED_DIGITS } else { DIGITS })[usize::from(u - 0x1e)],
        0x28 => b'\n',
        0x2a => 0x08,
        0x2b => b'\t',
        0x2c => b' ',
        0x2d..=0x38 => (if shift { SHIFTED_PUNCT } else { PUNCT })[usize::from(u - 0x2d)],
        _ => return None,
    })
}

/// Modifier-byte bits of either Ctrl key (LCtrl, RCtrl).
pub const CTRL: u8 = 0x11;
/// Modifier-byte bits of either Shift key (LShift, RShift).
pub const SHIFT: u8 = 0x22;

/// The byte typed by usage `u` with the boot report's modifier byte `mods`
/// held (US layout): with Ctrl, a letter gives its control character
/// (Ctrl+A..Z -> 0x01..0x1a, with or without Shift) and `[`, `\`, `]` give
/// ESC, 0x1c, 0x1d; any other key with Ctrl types what it types without
/// it. Esc types ESC (0x1b). Everything else is [`ascii`].
pub fn typed(u: u8, mods: u8) -> Option<u8> {
    if mods & CTRL != 0 {
        match u {
            0x04..=0x1d => return Some(u - 0x04 + 1),
            0x2f => return Some(0x1b), // [
            0x31 => return Some(0x1c), // \
            0x30 => return Some(0x1d), // ]
            _ => {}
        }
    }
    if u == 0x29 {
        return Some(0x1b);
    }
    ascii(u, mods & SHIFT != 0)
}

/// One decoded input event plus its echo character.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Input {
    /// The event as the attestor stamps and batches it.
    pub raw: RawInput,
    /// Key presses only: the byte typed (US layout, see [`typed`]).
    pub ascii: Option<u8>,
}

/// Keyboard state between boot reports.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Keyboard {
    modifiers: u8,
    keys: [u8; 6],
    /// Reports refused (phantom / error rollover, short).
    pub rollover: u64,
}

impl Keyboard {
    /// Decode one boot report (modifiers, reserved, six usages) into
    /// releases first, then presses. Error rollover (usage 1..=3 in a slot)
    /// changes nothing.
    pub fn report(&mut self, r: &[u8], out: &mut Vec<Input>) {
        if r.len() < 3 {
            self.rollover += 1;
            return;
        }
        let mut keys = [0u8; 6];
        for (i, k) in r[2..r.len().min(8)].iter().enumerate() {
            keys[i] = *k;
        }
        if keys.iter().any(|&k| (1..=3).contains(&k)) {
            self.rollover += 1;
            return;
        }
        let key = |code: u16, value: i32, ascii: Option<u8>| Input {
            raw: RawInput { device: Device::Keyboard, kind: Kind::Key, code, value },
            ascii,
        };
        let mods = r[0];
        for (bit, &code) in MODIFIERS.iter().enumerate() {
            let m = 1u8 << bit;
            if self.modifiers & m != 0 && mods & m == 0 {
                out.push(key(code, 0, None));
            }
        }
        for &k in &self.keys {
            if k >= 4 && !keys.contains(&k) && linux_key(k) != 0 {
                out.push(key(linux_key(k), 0, None));
            }
        }
        for (bit, &code) in MODIFIERS.iter().enumerate() {
            let m = 1u8 << bit;
            if self.modifiers & m == 0 && mods & m != 0 {
                out.push(key(code, 1, None));
            }
        }
        for &k in &keys {
            if k >= 4 && !self.keys.contains(&k) && linux_key(k) != 0 {
                out.push(key(linux_key(k), 1, typed(k, mods)));
            }
        }
        self.modifiers = mods;
        self.keys = keys;
    }

    /// Release everything held (the device went away).
    pub fn release_all(&mut self, out: &mut Vec<Input>) {
        self.report(&[0; 8], out);
    }
}

/// Mouse state between boot reports.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Mouse {
    buttons: u8,
    /// Reports too short to decode.
    pub short: u64,
}

impl Mouse {
    /// Decode one boot report (buttons, dx, dy, optional wheel).
    pub fn report(&mut self, r: &[u8], out: &mut Vec<Input>) {
        if r.len() < 3 {
            self.short += 1;
            return;
        }
        let ev = |kind: Kind, code: u16, value: i32| Input {
            raw: RawInput { device: Device::Mouse, kind, code, value },
            ascii: None,
        };
        for (bit, code) in [code::BTN_LEFT, code::BTN_RIGHT, code::BTN_MIDDLE].into_iter().enumerate() {
            let m = 1u8 << bit;
            if (self.buttons ^ r[0]) & m != 0 {
                out.push(ev(Kind::Key, code, i32::from(r[0] & m != 0)));
            }
        }
        self.buttons = r[0] & 7;
        for (code, v) in [(code::REL_X, r[1]), (code::REL_Y, r[2])] {
            if v != 0 {
                out.push(ev(Kind::Rel, code, i32::from(v as i8)));
            }
        }
        if let Some(&w) = r.get(3)
            && w != 0
        {
            out.push(ev(Kind::Rel, code::REL_WHEEL, i32::from(w as i8)));
        }
    }

    /// Release held buttons (the device went away).
    pub fn release_all(&mut self, out: &mut Vec<Input>) {
        self.report(&[0, 0, 0], out);
    }
}
