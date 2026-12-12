//! Kernel console: lock-free crash ring -> (serial, framebuffer).
//!
//! Every message is formatted on the caller's stack, pushed into the
//! [`LogPipe`] ring with a single reservation, then flushed by whichever CPU
//! currently holds the drain token. Nobody waits on anybody, and the newest
//! 16 KiB of output always survives in the ring for crash dumps.

use core::fmt::{self, Write};
use core::sync::atomic::{AtomicBool, Ordering};

use popcorn_console::{LogPipe, Sink};
use popcorn_frame::framebuffer::Framebuffer;
use popcorn_frame::{boot, serial};
use popcorn_hal::fbcon::FbConsole;

const RING_BYTES: usize = 16 * 1024;

static PIPE: LogPipe<RING_BYTES> = LogPipe::new();
static FBCON: FbConsole = FbConsole::new();
static FB_READY: AtomicBool = AtomicBool::new(false);
static PANIC_MODE: AtomicBool = AtomicBool::new(false);

struct Outputs {
    fb: Option<Framebuffer>,
}

impl Outputs {
    fn current() -> Self {
        // A client scanning out on the GOP fallback owns the screen; a panic
        // takes it back.
        let shown = !crate::gpu::GOP_ACTIVE.load(Ordering::Acquire) || PANIC_MODE.load(Ordering::Acquire);
        let fb =
            if FB_READY.load(Ordering::Acquire) && shown { boot::info().and_then(|b| b.framebuffer()) } else { None };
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
            FBCON.put_byte(fb, byte);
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
