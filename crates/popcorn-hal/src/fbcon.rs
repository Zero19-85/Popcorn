//! Lock-free framebuffer text console.
//!
//! All state lives in atomics, so a `static FbConsole` needs neither `unsafe`
//! nor a lock. It is meant to be driven by one drainer at a time (see
//! `popcorn_console::LogPipe`); concurrent callers can at worst garble pixels,
//! never memory.
//!
//! Supports `\n`, `\r`, `\t`, backspace, and ANSI SGR colours
//! (`ESC[0m`, `ESC[30..37m`, `ESC[90..97m`, `ESC[39m`, `ESC[1m`).

use core::sync::atomic::{AtomicU8, AtomicU16, AtomicU32, AtomicUsize, Ordering::Relaxed};

use popcorn_frame::framebuffer::{Framebuffer, Rgb};

use crate::font;

/// Largest supported grid (3840x2160 with 8x16 cells).
pub const MAX_COLS: usize = 480;
/// Largest supported grid (3840x2160 with 8x16 cells).
pub const MAX_ROWS: usize = 135;

/// Background colour.
pub const BACKGROUND: Rgb = Rgb::hex(0x14_1218);

/// ANSI 16-colour palette (0-7 normal, 8-15 bright).
pub const PALETTE: [Rgb; 16] = [
    Rgb::hex(0x1d_1b22),
    Rgb::hex(0xe0_5a4f),
    Rgb::hex(0x7f_c06a),
    Rgb::hex(0xe8_b04a),
    Rgb::hex(0x5f_8fd8),
    Rgb::hex(0xb0_7ad0),
    Rgb::hex(0x4f_b8b8),
    Rgb::hex(0xcc_c8c0),
    Rgb::hex(0x6a_6670),
    Rgb::hex(0xff_7a6e),
    Rgb::hex(0xa6_e38f),
    Rgb::hex(0xff_d866),
    Rgb::hex(0x86_b2ff),
    Rgb::hex(0xd6_a2ff),
    Rgb::hex(0x7a_e2e2),
    Rgb::hex(0xff_fbf0),
];

const DEFAULT_FG: u8 = 7;
/// An empty cell. Zero, so the static grid lives in `.bss`, not the image.
const BLANK: u16 = 0;
const TAB: usize = 8;

const ESC_NONE: u8 = 0;
const ESC_SEEN: u8 = 1;
const ESC_CSI: u8 = 2;

/// Text grid over a [`Framebuffer`]. Cells hold `(palette_index << 8) | ascii`.
#[derive(Debug)]
pub struct FbConsole {
    cells: [AtomicU16; MAX_COLS * MAX_ROWS],
    col: AtomicUsize,
    row: AtomicUsize,
    /// Current foreground, stored XOR [`DEFAULT_FG`] so the whole console is
    /// zero-initialised and lands in `.bss` instead of the kernel image.
    fg: AtomicU8,
    esc: AtomicU8,
    param: AtomicU32,
}

impl Default for FbConsole {
    fn default() -> Self {
        Self::new()
    }
}

fn glyph(ch: u8) -> &'static [u8; font::GLYPH_HEIGHT] {
    let ch = if (font::FIRST..=font::LAST).contains(&ch) { ch } else { b'?' };
    &font::GLYPHS[usize::from(ch - font::FIRST)]
}

/// Cells that look identical on screen compare equal (spaces and empty cells
/// are just background).
fn visual(cell: u16) -> u16 {
    if matches!(cell & 0xff, 0 | 0x20) { BLANK } else { cell }
}

impl FbConsole {
    /// A console with an empty grid.
    pub const fn new() -> Self {
        Self {
            cells: [const { AtomicU16::new(BLANK) }; MAX_COLS * MAX_ROWS],
            col: AtomicUsize::new(0),
            row: AtomicUsize::new(0),
            fg: AtomicU8::new(0),
            esc: AtomicU8::new(ESC_NONE),
            param: AtomicU32::new(0),
        }
    }

    /// Grid width in cells for `fb`.
    pub fn cols(fb: &Framebuffer) -> usize {
        (fb.width() / font::GLYPH_WIDTH).min(MAX_COLS)
    }

    /// Grid height in cells for `fb`.
    pub fn rows(fb: &Framebuffer) -> usize {
        (fb.height() / font::GLYPH_HEIGHT).min(MAX_ROWS)
    }

    /// Clear the screen and reset cursor and colour.
    pub fn clear(&self, fb: &Framebuffer) {
        fb.clear(BACKGROUND);
        for c in &self.cells {
            c.store(BLANK, Relaxed);
        }
        self.col.store(0, Relaxed);
        self.row.store(0, Relaxed);
        self.set_fg(DEFAULT_FG);
        self.esc.store(ESC_NONE, Relaxed);
    }

    fn draw_cell(fb: &Framebuffer, col: usize, row: usize, cell: u16) {
        let fg = fb.encode(PALETTE[usize::from(cell >> 8) & 15]);
        let bg = fb.encode(BACKGROUND);
        let x0 = col * font::GLYPH_WIDTH;
        let y0 = row * font::GLYPH_HEIGHT;
        for (dy, bits) in glyph(cell as u8).iter().enumerate() {
            let Some(line) = fb.row(y0 + dy) else { return };
            let Some(px) = line.get(x0..x0 + font::GLYPH_WIDTH) else { return };
            for (dx, p) in px.iter().enumerate() {
                p.store(if bits & (0x80 >> dx) != 0 { fg } else { bg }, Relaxed);
            }
        }
    }

    fn set_cell(&self, fb: &Framebuffer, col: usize, row: usize, cell: u16) {
        let old = self.cells[row * MAX_COLS + col].swap(cell, Relaxed);
        if visual(old) != visual(cell) {
            Self::draw_cell(fb, col, row, cell);
        }
    }

    /// Scroll up one line, redrawing only cells whose appearance changes.
    fn scroll(&self, fb: &Framebuffer) {
        let (cols, rows) = (Self::cols(fb), Self::rows(fb));
        for r in 0..rows.saturating_sub(1) {
            for c in 0..cols {
                let below = self.cells[(r + 1) * MAX_COLS + c].load(Relaxed);
                self.set_cell(fb, c, r, below);
            }
        }
        for c in 0..cols {
            self.set_cell(fb, c, rows - 1, BLANK);
        }
    }

    fn newline(&self, fb: &Framebuffer) {
        self.col.store(0, Relaxed);
        let rows = Self::rows(fb);
        let row = self.row.load(Relaxed) + 1;
        if row >= rows {
            self.scroll(fb);
            self.row.store(rows - 1, Relaxed);
        } else {
            self.row.store(row, Relaxed);
        }
    }

    fn put_glyph(&self, fb: &Framebuffer, ch: u8) {
        let cols = Self::cols(fb);
        if self.col.load(Relaxed) >= cols {
            self.newline(fb);
        }
        let (col, row) = (self.col.load(Relaxed), self.row.load(Relaxed));
        let cell = (u16::from(self.fg()) << 8) | u16::from(ch);
        self.set_cell(fb, col, row, cell);
        self.col.store(col + 1, Relaxed);
    }

    fn fg(&self) -> u8 {
        self.fg.load(Relaxed) ^ DEFAULT_FG
    }

    fn set_fg(&self, index: u8) {
        self.fg.store(index ^ DEFAULT_FG, Relaxed);
    }

    fn apply_sgr(&self, n: u32) {
        let fg = self.fg();
        let new = match n {
            0 | 39 => DEFAULT_FG,
            1 if fg < 8 => fg + 8,
            30..=37 => (n - 30) as u8,
            90..=97 => (n - 90 + 8) as u8,
            _ => fg,
        };
        self.set_fg(new);
    }

    /// Render one byte of output.
    pub fn put_byte(&self, fb: &Framebuffer, b: u8) {
        if Self::cols(fb) == 0 || Self::rows(fb) == 0 {
            return;
        }
        match self.esc.load(Relaxed) {
            ESC_SEEN => {
                self.esc.store(if b == b'[' { ESC_CSI } else { ESC_NONE }, Relaxed);
                self.param.store(0, Relaxed);
                return;
            }
            ESC_CSI => {
                match b {
                    b'0'..=b'9' => {
                        let p = self.param.load(Relaxed);
                        self.param.store(p.saturating_mul(10).saturating_add(u32::from(b - b'0')), Relaxed);
                    }
                    b';' | b'm' => {
                        self.apply_sgr(self.param.swap(0, Relaxed));
                        if b == b'm' {
                            self.esc.store(ESC_NONE, Relaxed);
                        }
                    }
                    0x40..=0x7e => self.esc.store(ESC_NONE, Relaxed), // unsupported final byte
                    _ => {}
                }
                return;
            }
            _ => {}
        }
        match b {
            0x1b => self.esc.store(ESC_SEEN, Relaxed),
            b'\n' => self.newline(fb),
            b'\r' => self.col.store(0, Relaxed),
            b'\t' => {
                let next = (self.col.load(Relaxed) / TAB + 1) * TAB;
                while self.col.load(Relaxed) < next.min(Self::cols(fb)) {
                    self.put_glyph(fb, b' ');
                }
            }
            0x08 => {
                let col = self.col.load(Relaxed);
                self.col.store(col.saturating_sub(1), Relaxed);
            }
            0x20..=0x7e => self.put_glyph(fb, b),
            // UTF-8: draw one replacement glyph per character, skip continuation bytes.
            0x80..=0xbf => {}
            0xc0..=0xff => self.put_glyph(fb, b'?'),
            _ => {}
        }
    }
}
