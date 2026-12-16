//! Kernel console: lock-free crash ring -> (serial, framebuffer).
//!
//! Every message is formatted on the caller's stack, pushed into the
//! [`LogPipe`] ring with a single reservation, then flushed by whichever CPU
//! currently holds the drain token. Nobody waits on anybody, and the newest
//! 16 KiB of output always survives in the ring for crash dumps.
//!
//! The framebuffer is shared with GOP scanout clients through [`Screen`],
//! which decides for every byte: while a client owns the screen
//! (`gpu::GOP_ACTIVE`) output reaches serial and the console's grid but
//! draws nothing, even in a drain that began before the client took it;
//! taking the screen waits out a draw already in progress; giving it back
//! repaints the grid ([`screen_released`]); a panic takes it back.
//!
//! The drain also cuts what it outputs into the record log ([`KMSG`]: 128
//! KiB, at most 4096 lines, the oldest dropped first) that `/dev/kmsg` and
//! `syslog` read: lines without the console's colours, stamped with the
//! monotonic clock when their first byte is drained, level 6 (level 0 once
//! the kernel panicked). The drain-token holder is its only writer.

use core::fmt::{self, Write};
use core::sync::atomic::{AtomicBool, Ordering};

use seraph_console::kmsg::RecordLog;
use seraph_console::{LogPipe, Sink};
use seraph_frame::framebuffer::Framebuffer;
use seraph_frame::{boot, serial};
use seraph_hal::fbcon::{FbConsole, Screen};

const RING_BYTES: usize = 16 * 1024;

static PIPE: LogPipe<RING_BYTES> = LogPipe::new();
static FBCON: FbConsole = FbConsole::new();
static SCREEN: Screen = Screen::new(&crate::gpu::GOP_ACTIVE);
static FB_READY: AtomicBool = AtomicBool::new(false);
static PANIC_MODE: AtomicBool = AtomicBool::new(false);
/// The kernel's record log: 16384 words (128 KiB), at most 4096 records.
static KMSG: RecordLog<16384, 4096> = RecordLog::new();

/// The kernel's record log (`/dev/kmsg`).
pub fn kmsg() -> &'static RecordLog<16384, 4096> {
    &KMSG
}

struct Outputs {
    fb: Option<Framebuffer>,
}

impl Outputs {
    fn current() -> Self {
        // Whether the screen is the console's is decided per byte (SCREEN).
        let fb = if FB_READY.load(Ordering::Acquire) { boot::info().and_then(|b| b.framebuffer()) } else { None };
        Self { fb }
    }
}

impl Sink for Outputs {
    fn put(&mut self, byte: u8) {
        if byte == b'\n' {
            serial::write_byte(b'\r');
        }
        serial::write_byte(byte);
        if let Some(fb) = &self.fb {
            SCREEN.put(&FBCON, fb, byte);
        }
        let level = if PANIC_MODE.load(Ordering::Relaxed) { 0 } else { 6 };
        KMSG.put(byte, level, || crate::platform::now_ns() / 1000);
    }

    fn refresh(&mut self) {
        if let Some(fb) = &self.fb {
            SCREEN.refresh(&FBCON, fb);
        }
    }

    fn dropped(&mut self, count: u64) {
        let mut line = LineBuf::new();
        let _ = write!(line, "\n[console: {} bytes dropped]\n", count);
        for &b in line.as_bytes() {
            self.put(b);
        }
    }
}

/// Clear the framebuffer and start mirroring the console onto it.
pub fn init(fb: Option<Framebuffer>) {
    if let Some(fb) = fb {
        FBCON.clear(&fb);
        FB_READY.store(true, Ordering::Release);
    }
}

/// The framebuffer console's grid: (rows, columns, width, height in
/// pixels), or `None` on a serial-only boot. The terminal reports it
/// through `TIOCGWINSZ`.
pub fn grid() -> Option<(u16, u16, u16, u16)> {
    if !FB_READY.load(Ordering::Acquire) {
        return None;
    }
    let fb = boot::info()?.framebuffer()?;
    let (rows, cols) = (FbConsole::rows(&fb), FbConsole::cols(&fb));
    let (w, h) = FbConsole::cell_size(&fb);
    let px = |cells: usize, size: usize| u16::try_from(cells * size).unwrap_or(u16::MAX);
    Some((rows as u16, cols as u16, px(cols, w), px(rows, h)))
}

/// Switch to crash mode: subsequent writes steal the drain token.
pub fn enter_panic_mode() {
    PANIC_MODE.store(true, Ordering::Release);
    SCREEN.force();
}

/// A GOP client has just taken the screen (`GOP_ACTIVE` set): return once
/// no console draw that may have missed the flag is still running, so the
/// client's first frame is never painted over.
pub fn screen_taken() {
    SCREEN.taken();
}

/// The last GOP client gave the screen back (`GOP_ACTIVE` cleared): repaint
/// the console's grid, including what was logged meanwhile, over the
/// client's leftovers. Done by whoever holds the drain token; if another
/// CPU holds it, its next byte repaints, so wait until one of us did.
pub fn screen_released() {
    SCREEN.released();
    let mut out = Outputs::current();
    while out.fb.is_some() && SCREEN.stale() && SCREEN.shown() {
        PIPE.pump(&mut out);
        core::hint::spin_loop();
    }
}

/// Write raw bytes to the console.
pub fn write_bytes(bytes: &[u8]) {
    let mut out = Outputs::current();
    if PANIC_MODE.load(Ordering::Acquire) {
        PIPE.ring().push(bytes);
        PIPE.force_pump(&mut out);
    } else {
        PIPE.write(bytes, &mut out);
    }
}

/// Fixed-size stack buffer so a whole message enters the ring atomically.
pub struct LineBuf {
    buf: [u8; 512],
    len: usize,
}

impl LineBuf {
    pub const fn new() -> Self {
        Self { buf: [0; 512], len: 0 }
    }

    fn as_bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }

    pub fn flush(&mut self) {
        write_bytes(self.as_bytes());
        self.len = 0;
    }
}

impl Write for LineBuf {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let mut bytes = s.as_bytes();
        while !bytes.is_empty() {
            if self.len == self.buf.len() {
                self.flush(); // overlong message: emit in chunks
            }
            let n = bytes.len().min(self.buf.len() - self.len);
            self.buf[self.len..self.len + n].copy_from_slice(&bytes[..n]);
            self.len += n;
            bytes = &bytes[n..];
        }
        Ok(())
    }
}

#[doc(hidden)]
pub fn _print(args: fmt::Arguments<'_>) {
    let mut line = LineBuf::new();
    let _ = line.write_fmt(args);
    line.flush();
}

/// Print to the kernel console.
#[macro_export]
macro_rules! kprint {
    ($($arg:tt)*) => { $crate::console::_print(format_args!($($arg)*)) };
}

/// Print a line to the kernel console.
#[macro_export]
macro_rules! kprintln {
    () => { $crate::console::_print(format_args!("\n")) };
    ($($arg:tt)*) => { $crate::console::_print(format_args!("{}\n", format_args!($($arg)*))) };
}
