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

use core::sync::atomic::Ordering::{Relaxed, SeqCst};
use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU16, AtomicU32, AtomicUsize, fence};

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

    fn set_cell(&self, fb: &Framebuffer, col: usize, row: usize, cell: u16, draw: bool) {
        let old = self.cells[row * MAX_COLS + col].swap(cell, Relaxed);
        if draw && visual(old) != visual(cell) {
            Self::draw_cell(fb, col, row, cell);
        }
    }

    /// Scroll up one line, redrawing only cells whose appearance changes.
    fn scroll(&self, fb: &Framebuffer, draw: bool) {
        let (cols, rows) = (Self::cols(fb), Self::rows(fb));
        for r in 0..rows.saturating_sub(1) {
            for c in 0..cols {
                let below = self.cells[(r + 1) * MAX_COLS + c].load(Relaxed);
                self.set_cell(fb, c, r, below, draw);
            }
        }
        for c in 0..cols {
            self.set_cell(fb, c, rows - 1, BLANK, draw);
        }
    }

    fn newline(&self, fb: &Framebuffer, draw: bool) {
        self.col.store(0, Relaxed);
        let rows = Self::rows(fb);
        let row = self.row.load(Relaxed) + 1;
        if row >= rows {
            self.scroll(fb, draw);
            self.row.store(rows - 1, Relaxed);
        } else {
            self.row.store(row, Relaxed);
        }
    }

    fn put_glyph(&self, fb: &Framebuffer, ch: u8, draw: bool) {
        let cols = Self::cols(fb);
        if self.col.load(Relaxed) >= cols {
            self.newline(fb, draw);
        }
        let (col, row) = (self.col.load(Relaxed), self.row.load(Relaxed));
        let cell = (u16::from(self.fg()) << 8) | u16::from(ch);
        self.set_cell(fb, col, row, cell, draw);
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
        self.put(fb, b, true);
    }

    /// Take one byte of output into the grid without drawing anything: the
    /// screen belongs to someone else for now ([`Screen`]). A later
    /// [`FbConsole::repaint`] shows it.
    pub fn put_byte_hidden(&self, fb: &Framebuffer, b: u8) {
        self.put(fb, b, false);
    }

    /// Draw the whole grid again over whatever is on the screen (a client
    /// that owned it scribbled there): background everywhere, then every
    /// cell that is not empty.
    pub fn repaint(&self, fb: &Framebuffer) {
        fb.clear(BACKGROUND);
        for row in 0..Self::rows(fb) {
            for col in 0..Self::cols(fb) {
                let cell = self.cells[row * MAX_COLS + col].load(Relaxed);
                if visual(cell) != BLANK {
                    Self::draw_cell(fb, col, row, cell);
                }
            }
        }
    }

    fn put(&self, fb: &Framebuffer, b: u8, draw: bool) {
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
            b'\n' => self.newline(fb, draw),
            b'\r' => self.col.store(0, Relaxed),
            b'\t' => {
                let next = (self.col.load(Relaxed) / TAB + 1) * TAB;
                while self.col.load(Relaxed) < next.min(Self::cols(fb)) {
                    self.put_glyph(fb, b' ', draw);
                }
            }
            0x08 => {
                let col = self.col.load(Relaxed);
                self.col.store(col.saturating_sub(1), Relaxed);
            }
            0x20..=0x7e => self.put_glyph(fb, b, draw),
            // UTF-8: draw one replacement glyph per character, skip continuation bytes.
            0x80..=0xbf => {}
            0xc0..=0xff => self.put_glyph(fb, b'?', draw),
            _ => {}
        }
    }
}

/// Who draws on the framebuffer: the console, or a client that took the
/// screen (a scanout on the GOP fallback), decided **per byte**.
///
/// * While `taken` is set (and no panic [`Screen::force`]d the screen back)
///   output only updates the console's grid; nothing is drawn.
/// * Whoever sets `taken` calls [`Screen::taken`] next: it waits for a draw
///   that began before the flag (at most one byte: a glyph or a scroll), so
///   once it returns no console pixel lands on the client's picture.
/// * When the screen comes back ([`Screen::released`]) the grid is stale:
///   the next byte, or [`Screen::refresh`], repaints all of it first.
///
/// Lock-free (atomics only), so a `static Screen` needs no `unsafe`.
#[derive(Debug)]
pub struct Screen {
    taken: &'static AtomicBool,
    forced: AtomicBool,
    drawing: AtomicU32,
    stale: AtomicBool,
}

impl Screen {
    /// A gate over `taken`, the flag the display driver sets while a client
    /// scans out.
    pub const fn new(taken: &'static AtomicBool) -> Self {
        Self { taken, forced: AtomicBool::new(false), drawing: AtomicU32::new(0), stale: AtomicBool::new(false) }
    }

    /// Whether the console may draw now.
    pub fn shown(&self) -> bool {
        !self.taken.load(SeqCst) || self.forced.load(SeqCst)
    }

    /// One byte of output: drawn (after a pending repaint) while the screen
    /// is the console's, only kept in the grid otherwise.
    pub fn put(&self, con: &FbConsole, fb: &Framebuffer, b: u8) {
        self.drawing.fetch_add(1, SeqCst);
        fence(SeqCst);
        if self.shown() {
            if self.stale.swap(false, SeqCst) {
                con.repaint(fb);
            }
            con.put_byte(fb, b);
        } else {
            con.put_byte_hidden(fb, b);
        }
        self.drawing.fetch_sub(1, SeqCst);
    }

    /// Repaint now if the grid is stale and the screen is the console's.
    pub fn refresh(&self, con: &FbConsole, fb: &Framebuffer) {
        self.drawing.fetch_add(1, SeqCst);
        fence(SeqCst);
        if self.shown() && self.stale.swap(false, SeqCst) {
            con.repaint(fb);
        }
        self.drawing.fetch_sub(1, SeqCst);
    }

    /// A client has just set `taken`: wait until no console draw that may
    /// have missed the flag is still in progress.
    pub fn taken(&self) {
        fence(SeqCst);
        while self.drawing.load(SeqCst) != 0 {
            core::hint::spin_loop();
        }
    }

    /// The client gave the screen back (`taken` cleared): the next draw
    /// repaints the grid over its leftovers.
    pub fn released(&self) {
        self.stale.store(true, SeqCst);
    }

    /// Whether a repaint is still pending.
    pub fn stale(&self) -> bool {
        self.stale.load(SeqCst)
    }

    /// A panic takes the screen back from any client, repainting the grid
    /// first (so the log leading up to it is on screen too).
    pub fn force(&self) {
        if !self.forced.swap(true, SeqCst) && self.taken.load(SeqCst) {
            self.stale.store(true, SeqCst);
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

    fn snapshot(fb: &Framebuffer) -> Vec<u32> {
        (0..fb.height()).flat_map(|y| (0..fb.width()).map(move |x| (x, y))).map(|(x, y)| pixel(fb, x, y)).collect()
    }

    fn gate() -> (&'static AtomicBool, &'static Screen) {
        let taken: &'static AtomicBool = Box::leak(Box::new(AtomicBool::new(false)));
        (taken, Box::leak(Box::new(Screen::new(taken))))
    }

    /// Text of `n` numbered lines (enough of them scroll the grid).
    fn lines(from: usize, n: usize) -> Vec<u8> {
        (from..from + n)
            .flat_map(|i| alloc::format!("\x1b[3{}mline {i} of the boot log\x1b[0m\n", i % 8).into_bytes())
            .collect()
    }

    #[test]
    fn a_client_taking_the_screen_mid_drain_gets_no_console_pixels() {
        let (fb, _) = surface(320, 200, 320, PixelFormat::BGRX);
        let (taken, screen) = gate();
        let c = console();
        c.clear(&fb);
        let text = lines(0, 60);
        let flip = text.len() / 3;
        let mut serial = Vec::new();
        let mut owned = None;
        // One drain: the sink decides for every byte, so the flag set part
        // of the way through counts from the next byte on.
        for (i, &b) in text.iter().enumerate() {
            if i == flip {
                taken.store(true, Ordering::SeqCst);
                screen.taken();
                for y in 0..fb.height() {
                    for p in fb.row(y).unwrap() {
                        p.store(0x0012_3456, Ordering::Relaxed); // the client's picture
                    }
                }
                owned = Some(snapshot(&fb));
            }
            serial.push(b);
            screen.put(c, &fb, b);
        }
        assert_eq!(serial, text, "serial gets every byte");
        assert_eq!(Some(snapshot(&fb)), owned, "nothing drawn over the client after the flag");

        // Given back: one repaint shows everything, as if it had been drawn.
        taken.store(false, Ordering::SeqCst);
        screen.released();
        assert!(screen.stale());
        screen.refresh(c, &fb);
        assert!(!screen.stale());
        let (reference, _) = surface(320, 200, 320, PixelFormat::BGRX);
        let r = console();
        r.clear(&reference);
        for &b in &text {
            r.put_byte(&reference, b);
        }
        assert_eq!(snapshot(&fb), snapshot(&reference), "the repaint matches a console that drew all along");

        // Later bytes draw again, incrementally.
        for b in lines(60, 3) {
            screen.put(c, &fb, b);
            r.put_byte(&reference, b);
        }
        assert_eq!(snapshot(&fb), snapshot(&reference));
    }

    #[test]
    fn taking_the_screen_waits_for_a_draw_in_progress() {
        extern crate std;
        use alloc::sync::Arc;
        let (fb, _) = surface(640, 400, 640, PixelFormat::BGRX);
        let (taken, screen) = gate();
        let c = console();
        c.clear(&fb);
        let stop = Arc::new(AtomicBool::new(false));
        let drainer = {
            let stop = stop.clone();
            std::thread::spawn(move || {
                let mut i = 0;
                while !stop.load(Ordering::Relaxed) {
                    for b in lines(i, 1) {
                        screen.put(c, &fb, b);
                    }
                    i += 1;
                }
            })
        };
        std::thread::sleep(std::time::Duration::from_millis(5));
        taken.store(true, Ordering::SeqCst);
        screen.taken();
        let owned = snapshot(&fb);
        std::thread::sleep(std::time::Duration::from_millis(20));
        assert_eq!(snapshot(&fb), owned, "a scroll that began before the flag finished before taken() returned");
        stop.store(true, Ordering::Relaxed);
        drainer.join().unwrap();
        assert_eq!(snapshot(&fb), owned);
    }

    #[test]
    fn taken_blocks_until_the_draw_in_progress_ends() {
        extern crate std;
        let (taken, screen) = gate();
        // A draw that read the flag before it was set and is still running.
        screen.drawing.fetch_add(1, Ordering::SeqCst);
        taken.store(true, Ordering::SeqCst);
        let done: &'static AtomicBool = Box::leak(Box::new(AtomicBool::new(false)));
        let waiter = std::thread::spawn(move || {
            screen.taken();
            done.store(true, Ordering::SeqCst);
        });
        std::thread::sleep(std::time::Duration::from_millis(30));
        assert!(!done.load(Ordering::SeqCst), "taken() returned while a draw was in progress");
        screen.drawing.fetch_sub(1, Ordering::SeqCst);
        waiter.join().unwrap();
        assert!(done.load(Ordering::SeqCst));
    }

    #[test]
    fn a_panic_takes_the_screen_back_and_repaints() {
        let (fb, _) = surface(320, 200, 320, PixelFormat::BGRX);
        let (taken, screen) = gate();
        let c = console();
        c.clear(&fb);
        taken.store(true, Ordering::SeqCst);
        for b in lines(0, 5) {
            screen.put(c, &fb, b);
        }
        let blank = snapshot(&fb);
        screen.force();
        assert!(screen.shown() && screen.stale());
        screen.put(c, &fb, b'!');
        assert!(!screen.stale());
        assert_ne!(snapshot(&fb), blank, "the hidden lines and the panic text are on screen");
    }
}
