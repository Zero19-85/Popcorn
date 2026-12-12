//! Lock-free framebuffer text console.
//!
//! All state lives in atomics, so a `static FbConsole` needs neither `unsafe`
//! nor a lock. It is meant to be driven by one drainer at a time (see
//! `popcorn_console::LogPipe`); concurrent callers can at worst garble pixels,
//! never memory.
//!
//! Supports `\n`, `\r`, `\t`, backspace, and ANSI SGR colours
//! (`ESC[0m`, `ESC[30..37m`, `ESC[90..97m`, `ESC[39m`, `ESC[1m`).
//!
//! Any GOP mode works: glyphs are drawn row by row through the frame's
//! bounds-checked rows (padded pitches never touched, nothing written past
//! the visible area), colours are encoded for the mode's channel layout
//! (BGRX, RGBX or narrower masks), and on large monitors each glyph pixel
//! becomes a `scale x scale` block ([`FbConsole::scale`]: 2x from 3200x1600,
//! 3x from 6400x3200) so a 4K or 8K diagnostic screen stays readable. The
//! grid is capped at [`MAX_COLS`] x [`MAX_ROWS`]; anything beyond is left
//! as background.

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

    /// Glyph magnification for `fb`: 1, 2 from 3200x1600 (4K, 5K), 3 from
    /// 6400x3200 (8K).
    pub fn scale(fb: &Framebuffer) -> usize {
        let at = |w: usize, h: usize| usize::from(fb.width() >= w && fb.height() >= h);
        1 + at(3200, 1600) + at(6400, 3200)
    }

    /// One cell's width and height in pixels for `fb`.
    pub fn cell_size(fb: &Framebuffer) -> (usize, usize) {
        (font::GLYPH_WIDTH * Self::scale(fb), font::GLYPH_HEIGHT * Self::scale(fb))
    }

    /// Grid width in cells for `fb`.
    pub fn cols(fb: &Framebuffer) -> usize {
        (fb.width() / (font::GLYPH_WIDTH * Self::scale(fb))).min(MAX_COLS)
    }

    /// Grid height in cells for `fb`.
    pub fn rows(fb: &Framebuffer) -> usize {
        (fb.height() / (font::GLYPH_HEIGHT * Self::scale(fb))).min(MAX_ROWS)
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
        let s = Self::scale(fb);
        let (w, h) = (font::GLYPH_WIDTH * s, font::GLYPH_HEIGHT * s);
        let (x0, y0) = (col * w, row * h);
        // An empty cell (scrolled in, or a space) is pure background; drawing
        // it as a glyph would render NUL as a faint '?' in palette colour 0.
        let blank = [0u8; font::GLYPH_HEIGHT];
        let bits = if visual(cell) == BLANK { &blank } else { glyph(cell as u8) };
        for (dy, bits) in bits.iter().enumerate() {
            for sy in 0..s {
                let Some(line) = fb.row(y0 + dy * s + sy) else { return };
                let Some(px) = line.get(x0..x0 + w) else { return };
                for (dx, p) in px.iter().enumerate() {
                    p.store(if bits & (0x80 >> (dx / s)) != 0 { fg } else { bg }, Relaxed);
                }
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

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::boxed::Box;
    use alloc::vec::Vec;
    use core::sync::atomic::Ordering;

    use popcorn_frame::framebuffer::PixelFormat;

    const SENTINEL: u32 = 0xdead_beef;

    /// A padded off-screen framebuffer (and its memory) filled with a sentinel.
    fn surface(width: usize, height: usize, stride: usize, format: PixelFormat) -> (Framebuffer, &'static [AtomicU32]) {
        let px: &'static [AtomicU32] = Vec::leak((0..stride * height).map(|_| AtomicU32::new(SENTINEL)).collect());
        (Framebuffer::from_static(px, width, height, stride, format).unwrap(), px)
    }

    fn pixel(fb: &Framebuffer, x: usize, y: usize) -> u32 {
        fb.row(y).unwrap()[x].load(Ordering::Relaxed)
    }

    /// Every padding pixel (x >= width) of every row still holds the sentinel.
    fn padding_untouched(fb: &Framebuffer, px: &[AtomicU32]) -> bool {
        (0..fb.height()).all(|y| {
            px[y * fb.stride() + fb.width()..(y + 1) * fb.stride()]
                .iter()
                .all(|p| p.load(Ordering::Relaxed) == SENTINEL)
        })
    }

    fn console() -> &'static FbConsole {
        Box::leak(Box::new(FbConsole::new()))
    }

    fn print(c: &FbConsole, fb: &Framebuffer, s: &str) {
        for b in s.bytes() {
            c.put_byte(fb, b);
        }
    }

    #[test]
    fn grid_and_scale_per_mode() {
        // (width, height, scale, cols, rows)
        for (w, h, s, cols, rows) in [
            (1280, 800, 1, 160, 50),
            (1366, 768, 1, 170, 48),
            (1920, 1080, 1, 240, 67),
            (2560, 1440, 1, 320, 90),
            (3440, 1440, 1, 430, 90),
            (3840, 2160, 2, 240, 67),
            (5120, 2880, 2, 320, 90),
            (7680, 4320, 3, 320, 90),
            (7, 15, 1, 0, 0),
        ] {
            let (fb, _) = surface(w, h, w, PixelFormat::BGRX);
            assert_eq!((FbConsole::scale(&fb), FbConsole::cols(&fb), FbConsole::rows(&fb)), (s, cols, rows), "{w}x{h}");
        }
        // A grid wider than MAX_COLS (super-ultrawide at 1x) is capped.
        let (fb, _) = surface(5120, 1440, 5120, PixelFormat::BGRX);
        assert_eq!((FbConsole::cols(&fb), FbConsole::rows(&fb)), (MAX_COLS, 90));
    }

    #[test]
    fn padded_pitch_both_channel_orders() {
        // 1366x768 is the classic non-tight mode (pitch 1376 pixels); 3 rows.
        for format in [PixelFormat::BGRX, PixelFormat::RGBX] {
            let (fb, px) = surface(1366, 48, 1376, format);
            let c = console();
            c.clear(&fb);
            // More lines than the grid holds (it scrolls), each running off
            // the right edge.
            for i in 0..8 {
                print(c, &fb, &alloc::format!("\x1b[91mline {i} {}\n", "#".repeat(200)));
            }
            assert_eq!(FbConsole::cols(&fb), 170, "the last 6 pixels hold no cell");
            assert!(padding_untouched(&fb, px), "{format:?}");
            let (bg, red) = (fb.encode(BACKGROUND), fb.encode(PALETTE[9]));
            let mut seen_red = false;
            for y in 0..48 {
                for x in 0..1366 {
                    let p = pixel(&fb, x, y);
                    assert!(p == bg || p == red, "{format:?} ({x},{y}) = {p:#x}");
                    seen_red |= p == red;
                }
            }
            assert!(seen_red);
            assert_eq!(pixel(&fb, 1365, 47), bg);
        }
        // The channel order really differs in memory.
        let ((b, _), (r, _)) = (surface(1, 1, 1, PixelFormat::BGRX), surface(1, 1, 1, PixelFormat::RGBX));
        assert_eq!(b.encode(PALETTE[9]), 0x00ff_7a6e);
        assert_eq!(r.encode(PALETTE[9]), 0x006e_7aff);
    }

    #[test]
    fn uhd_at_2x_stays_inside_the_mode() {
        let (fb, px) = surface(3840, 2160, 3840 + 128, PixelFormat::RGBX);
        assert_eq!(FbConsole::scale(&fb), 2);
        let c = console();
        c.clear(&fb);
        for _ in 0..70 {
            print(c, &fb, &"@".repeat(300));
            print(c, &fb, "\n");
        }
        assert!(padding_untouched(&fb, px));
        // A 2x glyph is made of 2x2 blocks: pixels come in equal pairs
        // horizontally and each pixel row is doubled.
        let fg = fb.encode(PALETTE[usize::from(DEFAULT_FG)]);
        let mut seen_fg = false;
        for y in (0..32).step_by(2) {
            let row: Vec<u32> = (0..16).map(|x| pixel(&fb, x, y)).collect();
            let next: Vec<u32> = (0..16).map(|x| pixel(&fb, x, y + 1)).collect();
            assert_eq!(row, next, "row {y} doubled");
            for pair in row.chunks(2) {
                assert_eq!(pair[0], pair[1]);
            }
            seen_fg |= row.contains(&fg);
        }
        assert!(seen_fg);
    }

    #[test]
    fn tiny_mode_draws_nothing() {
        let (fb, _) = surface(7, 15, 8, PixelFormat::BGRX);
        let c = console();
        print(c, &fb, "hello\n\x1b[31mworld\t\x08");
        assert_eq!(pixel(&fb, 0, 0), SENTINEL, "no cell fits: nothing drawn, nothing panics");
    }
}
