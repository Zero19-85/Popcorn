//! 16550 UART on COM1 (I/O port 0x3F8), polled, output-only.
//!
//! Used as the always-available debug sink (QEMU `-serial stdio`). The safe API
//! only ever touches the COM1 register block.

use core::fmt;
use core::sync::atomic::{AtomicBool, Ordering};

use crate::port;

const COM1: u16 = 0x3F8;
const LSR_THR_EMPTY: u8 = 1 << 5;
/// Bounded wait so a missing/stuck UART can never hang the kernel.
const TX_SPIN_LIMIT: u32 = 100_000;

static READY: AtomicBool = AtomicBool::new(false);

fn outb(port: u16, value: u8) {
    debug_assert!((COM1..COM1 + 8).contains(&port));
    // SAFETY: only called with ports in the COM1 register block (0x3F8..=0x3FF),
    // whose writes affect the UART alone and never Rust-visible memory.
    unsafe { port::outb(port, value) }
}

fn inb(port: u16) -> u8 {
    debug_assert!((COM1..COM1 + 8).contains(&port));
    // SAFETY: as for `outb`; reading the COM1 line-status register has no side
    // effects on memory.
    unsafe { port::inb(port) }
}

/// Program COM1 for 115200 8N1 with FIFOs. Called once by the frame at entry.
pub(crate) fn init() {
    outb(COM1 + 1, 0x00); // disable UART interrupts
    outb(COM1 + 3, 0x80); // DLAB on
    outb(COM1, 0x01); // divisor low: 115200 baud
    outb(COM1 + 1, 0x00); // divisor high
    outb(COM1 + 3, 0x03); // 8 bits, no parity, 1 stop, DLAB off
    outb(COM1 + 2, 0xC7); // enable + clear FIFOs, 14-byte threshold
    outb(COM1 + 4, 0x03); // DTR + RTS
    READY.store(true, Ordering::Release);
}

/// Write one raw byte (no newline translation).
pub fn write_byte(byte: u8) {
    if !READY.load(Ordering::Acquire) {
        return;
    }
    let mut spins = 0;
    while inb(COM1 + 5) & LSR_THR_EMPTY == 0 && spins < TX_SPIN_LIMIT {
        core::hint::spin_loop();
        spins += 1;
    }
    outb(COM1, byte);
}

/// Write bytes, translating `\n` to `\r\n` for terminals.
pub fn write_bytes(bytes: &[u8]) {
    for &b in bytes {
        if b == b'\n' {
            write_byte(b'\r');
        }
        write_byte(b);
    }
}

/// Write a string, translating `\n` to `\r\n`.
pub fn write_str(s: &str) {
    write_bytes(s.as_bytes());
}

/// `core::fmt` adapter over [`write_str`], for the frame's last-resort messages.
#[derive(Debug)]
pub struct Writer;

impl fmt::Write for Writer {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        write_str(s);
        Ok(())
    }
}
