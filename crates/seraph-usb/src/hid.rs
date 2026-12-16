//! HID input: boot keyboard reports diffed into key presses and
//! releases (Linux key codes, the codes `ophanim-attest` batches carry),
//! mouse reports (boot layout, or the layout of the mouse's report
//! descriptor) into buttons and relative motion, and the US-layout
//! text typed (for the terminal and the kernel console's echo): printable
//! ASCII, Enter, Backspace, Tab, Esc, and control characters for
//! Ctrl+letter (`^C`, `^D`, `^U`, ...). Also the Consumer page keys of a
//! report-protocol interface ([`Consumer`], laid out by
//! [`crate::report`]): the assistant key and six media keys, as keyboard
//! key events with no text.

use alloc::vec::Vec;

use seraph_hal::hid::{Device, Kind, RawInput};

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
    /// `KEY_MUTE`.
    pub const KEY_MUTE: u16 = 113;
    /// `KEY_VOLUMEDOWN`.
    pub const KEY_VOLUMEDOWN: u16 = 114;
    /// `KEY_VOLUMEUP`.
    pub const KEY_VOLUMEUP: u16 = 115;
    /// `KEY_NEXTSONG`.
    pub const KEY_NEXTSONG: u16 = 163;
    /// `KEY_PLAYPAUSE`.
    pub const KEY_PLAYPAUSE: u16 = 164;
    /// `KEY_PREVIOUSSONG`.
    pub const KEY_PREVIOUSSONG: u16 = 165;
    /// `KEY_ASSISTANT` (Consumer usage 0x1CB, AL Context-aware Desktop
    /// Assistant).
    pub const KEY_ASSISTANT: u16 = 583;
}

/// The Consumer page usages read, with their Linux key codes (as
/// `hid-input.c` maps them).
pub const CONSUMER_KEYS: [(u16, u16); 7] = [
    (0x0b5, code::KEY_NEXTSONG),
    (0x0b6, code::KEY_PREVIOUSSONG),
    (0x0cd, code::KEY_PLAYPAUSE),
    (0x0e2, code::KEY_MUTE),
    (0x0e9, code::KEY_VOLUMEUP),
    (0x0ea, code::KEY_VOLUMEDOWN),
    (0x1cb, code::KEY_ASSISTANT),
];

/// Linux key code of Consumer page usage `u`; 0 for every usage not in
/// [`CONSUMER_KEYS`] (not reported).
pub fn consumer_key(u: u16) -> u16 {
    CONSUMER_KEYS.iter().find(|&&(usage, _)| usage == u).map_or(0, |&(_, k)| k)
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
/// Modifier-byte bits of either Alt key (LAlt, RAlt / AltGr).
pub const ALT: u8 = 0x44;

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
    /// Key presses only: an Alt key was held (a terminal types `ESC`
    /// before [`ascii`](Self::ascii)).
    pub alt: bool,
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
            alt: ascii.is_some() && r[0] & ALT != 0,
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

/// Mouse state between reports: the 3- or 4-byte boot layout (buttons,
/// dx, dy, optional wheel), or the layout its report descriptor gives
/// ([`crate::report::MouseMap`]: a leading report ID, 12- or 16-bit axes,
/// buttons anywhere in the report).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Mouse {
    buttons: u8,
    map: Option<crate::report::MouseMap>,
    /// Reports too short to decode.
    pub short: u64,
    /// Reports with another report ID than the pointer's (ignored).
    pub other: u64,
}

impl Mouse {
    /// A decoder for report-protocol reports laid out as `map` says.
    pub fn with_map(map: crate::report::MouseMap) -> Self {
        Self { map: Some(map), ..Self::default() }
    }

    /// Whether reports are decoded through a report descriptor (report
    /// protocol) rather than as boot reports.
    pub fn report_protocol(&self) -> bool {
        self.map.is_some()
    }

    /// Decode one report: button changes, then dx, dy and the wheel (each
    /// only when non-zero).
    pub fn report(&mut self, r: &[u8], out: &mut Vec<Input>) {
        let Some(m) = self.map else {
            if r.len() < 3 {
                self.short += 1;
                return;
            }
            let wheel = r.get(3).map_or(0, |&w| i32::from(w as i8));
            self.emit(r[0], i32::from(r[1] as i8), i32::from(r[2] as i8), wheel, out);
            return;
        };
        let data = if m.ids {
            match r.split_first() {
                Some((&id, rest)) if id == m.report_id => rest,
                Some(_) => {
                    self.other += 1;
                    return;
                }
                None => {
                    self.short += 1;
                    return;
                }
            }
        } else {
            r
        };
        let (Some(x), Some(y)) = (m.x.read(data), m.y.read(data)) else {
            self.short += 1;
            return;
        };
        let mut buttons = 0u8;
        for (i, b) in m.buttons.iter().enumerate() {
            if b.and_then(|b| b.read(data)).is_some_and(|v| v != 0) {
                buttons |= 1 << i;
            }
        }
        let wheel = m.wheel.and_then(|w| w.read(data)).unwrap_or(0);
        self.emit(buttons, clamp(x), clamp(y), clamp(wheel), out);
    }

    fn emit(&mut self, buttons: u8, dx: i32, dy: i32, wheel: i32, out: &mut Vec<Input>) {
        let ev = |kind: Kind, code: u16, value: i32| Input {
            raw: RawInput { device: Device::Mouse, kind, code, value },
            ascii: None,
            alt: false,
        };
        let buttons = buttons & 7;
        for (bit, code) in [code::BTN_LEFT, code::BTN_RIGHT, code::BTN_MIDDLE].into_iter().enumerate() {
            let m = 1u8 << bit;
            if (self.buttons ^ buttons) & m != 0 {
                out.push(ev(Kind::Key, code, i32::from(buttons & m != 0)));
            }
        }
        self.buttons = buttons;
        for (code, v) in [(code::REL_X, dx), (code::REL_Y, dy), (code::REL_WHEEL, wheel)] {
            if v != 0 {
                out.push(ev(Kind::Rel, code, v));
            }
        }
    }

    /// Release held buttons (the device went away).
    pub fn release_all(&mut self, out: &mut Vec<Input>) {
        self.emit(0, 0, 0, 0, out);
    }
}

/// A report value as an event value (a 32-bit unsigned field saturates).
fn clamp(v: i64) -> i32 {
    i32::try_from(v).unwrap_or(if v < 0 { i32::MIN } else { i32::MAX })
}

/// Consumer keys held at once per interface (more are ignored until some
/// are released).
pub const MAX_CONSUMER_HELD: usize = 16;

/// Consumer page keys of a report-protocol interface between reports.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Consumer {
    map: crate::report::ConsumerMap,
    /// (report ID, Linux key code) held.
    held: Vec<(u8, u16)>,
    /// Reports refused (a report ID of 0 where IDs are used, empty).
    pub refused: u64,
}

impl Consumer {
    /// A decoder for the fields `map` describes.
    pub fn new(map: crate::report::ConsumerMap) -> Self {
        Self { map, held: Vec::new(), refused: 0 }
    }

    /// Decode one input report: the keys of its report ID whose state
    /// changed, releases first, then presses (no text). Reports of other
    /// IDs (a combo's keyboard or mouse collection) change nothing.
    pub fn report(&mut self, r: &[u8], out: &mut Vec<Input>) {
        let (id, data) = if self.map.ids {
            match r.split_first() {
                Some((&id, rest)) if id != 0 => (id, rest),
                _ => {
                    self.refused += 1;
                    return;
                }
            }
        } else {
            (0, r)
        };
        if !self.map.fields.iter().any(|f| f.report_id == id) {
            return;
        }
        let mut usages = Vec::new();
        for f in self.map.fields.iter().filter(|f| f.report_id == id) {
            f.held(data, &mut usages);
        }
        let mut now: Vec<u16> = Vec::new();
        for k in usages.into_iter().map(consumer_key) {
            if k != 0 && !now.contains(&k) {
                now.push(k);
            }
        }
        self.apply(id, &now, out);
    }

    fn apply(&mut self, id: u8, now: &[u16], out: &mut Vec<Input>) {
        let key = |code: u16, value: i32| Input {
            raw: RawInput { device: Device::Keyboard, kind: Kind::Key, code, value },
            ascii: None,
            alt: false,
        };
        let mut i = 0;
        while i < self.held.len() {
            let (rid, k) = self.held[i];
            if rid == id && !now.contains(&k) {
                out.push(key(k, 0));
                self.held.remove(i);
            } else {
                i += 1;
            }
        }
        for &k in now {
            if !self.held.contains(&(id, k)) && self.held.len() < MAX_CONSUMER_HELD {
                out.push(key(k, 1));
                self.held.push((id, k));
            }
        }
    }

    /// Release everything held (the device went away).
    pub fn release_all(&mut self, out: &mut Vec<Input>) {
        let ids: Vec<u8> = self.held.iter().map(|h| h.0).collect();
        for id in ids {
            self.apply(id, &[], out);
        }
    }
}
