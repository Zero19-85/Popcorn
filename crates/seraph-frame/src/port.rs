//! Raw x86 I/O-port access (crate-internal).

use core::arch::asm;

/// Write a byte to an I/O port.
///
/// # Safety
/// `port` must belong to a device owned by the frame whose response to `value`
/// cannot violate memory safety (e.g. a UART data register, PIC mask register).
pub(crate) unsafe fn outb(port: u16, value: u8) {
    // SAFETY: forwarded caller contract; `out` touches no Rust-visible memory.
    unsafe { asm!("out dx, al", in("dx") port, in("al") value, options(nomem, nostack, preserves_flags)) }
}

/// Read a byte from an I/O port.
///
/// # Safety
/// As for [`outb`]: reading `port` must have no memory-safety-relevant side effects.
pub(crate) unsafe fn inb(port: u16) -> u8 {
    let value: u8;
    // SAFETY: forwarded caller contract.
    unsafe { asm!("in al, dx", in("dx") port, out("al") value, options(nomem, nostack, preserves_flags)) }
    value
}

/// Write a word to an I/O port.
///
/// # Safety
/// As for [`outb`].
pub(crate) unsafe fn outw(port: u16, value: u16) {
    // SAFETY: forwarded caller contract; `out` touches no Rust-visible memory.
    unsafe { asm!("out dx, ax", in("dx") port, in("ax") value, options(nomem, nostack, preserves_flags)) }
}

/// Read a word from an I/O port.
///
/// # Safety
/// As for [`inb`].
pub(crate) unsafe fn inw(port: u16) -> u16 {
    let value: u16;
    // SAFETY: forwarded caller contract.
    unsafe { asm!("in ax, dx", in("dx") port, out("ax") value, options(nomem, nostack, preserves_flags)) }
    value
}

/// Read a dword from an I/O port.
///
/// # Safety
/// As for [`inb`].
pub(crate) unsafe fn inl(port: u16) -> u32 {
    let value: u32;
    // SAFETY: forwarded caller contract.
    unsafe { asm!("in eax, dx", in("dx") port, out("eax") value, options(nomem, nostack, preserves_flags)) }
    value
}

/// Mask every line of both legacy 8259 PICs. Their power-on vector bases
/// (0x08/0x70) collide with CPU exception vectors, so a stray legacy IRQ could
/// otherwise masquerade as a #DF or #GP. Aetherion uses the APIC exclusively.
pub(crate) fn mask_legacy_pic() {
    // SAFETY: 0x21/0xA1 are the 8259 interrupt-mask registers; masking all
    // lines only suppresses interrupt delivery.
    unsafe {
        outb(0x21, 0xFF);
        outb(0xA1, 0xFF);
    }
}
