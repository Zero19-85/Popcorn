//! CMOS real-time clock (mechanism only).
//!
//! The frame reads the raw clock registers through the legacy index/data
//! ports `0x70`/`0x71` and hands back a [`RtcRaw`] snapshot. Decoding (BCD or
//! binary, 12/24-hour, century) and deciding whether the result is plausible
//! is policy and lives in `popcorn-hal::rtc`.
//!
//! Reads are guarded against the once-per-second update: the frame waits for
//! the update-in-progress flag (status register A bit 7) to clear, takes a
//! snapshot, waits again, takes a second one, and only accepts two identical
//! snapshots in a row. All accesses go through one lock (the index/data pair
//! is shared state), and the NMI-disable bit of the index port is never set.
//! Waits are bounded, so a board without a CMOS RTC (every register reads
//! `0xFF`) gives [`RtcError::NotPresent`] instead of hanging.

use crate::port;
use crate::sync::SpinLock;

const INDEX: u16 = 0x70;
const DATA: u16 = 0x71;

/// Clock register indices.
pub mod reg {
    /// Seconds.
    pub const SECONDS: u8 = 0x00;
    /// Minutes.
    pub const MINUTES: u8 = 0x02;
    /// Hours (bit 7 = PM in 12-hour mode).
    pub const HOURS: u8 = 0x04;
    /// Day of the month.
    pub const DAY: u8 = 0x07;
    /// Month.
    pub const MONTH: u8 = 0x08;
    /// Year within the century.
    pub const YEAR: u8 = 0x09;
    /// Status A (bit 7: update in progress).
    pub const STATUS_A: u8 = 0x0A;
    /// Status B (bit 1: 24-hour mode, bit 2: binary mode).
    pub const STATUS_B: u8 = 0x0B;
    /// First general-purpose CMOS RAM byte (where a FADT century register
    /// may live). Status C/D (0x0C/0x0D) are never read: reading C
    /// acknowledges interrupts.
    pub const RAM_FIRST: u8 = 0x0E;
    /// Last index reachable without setting the NMI-disable bit.
    pub const RAM_LAST: u8 = 0x7F;
}

/// Status A: update in progress.
pub const STATUS_A_UIP: u8 = 0x80;
/// Status B: 24-hour mode.
pub const STATUS_B_24H: u8 = 0x02;
/// Status B: binary (not BCD) values.
pub const STATUS_B_BINARY: u8 = 0x04;

/// Register reads spent waiting for one update to finish (an update takes
/// under 2 ms; a port read takes about a microsecond).
const UIP_SPINS: u32 = 20_000;
/// Snapshot pairs tried before giving up.
const ATTEMPTS: u32 = 8;

/// One consistent snapshot of the clock registers, undecoded.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[allow(missing_docs)]
pub struct RtcRaw {
    pub seconds: u8,
    pub minutes: u8,
    pub hours: u8,
    pub day: u8,
    pub month: u8,
    pub year: u8,
    /// The FADT century register, if one was named.
    pub century: Option<u8>,
    /// Status B (data mode and hour format).
    pub status_b: u8,
}

/// Why no snapshot was taken.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RtcError {
    /// The century register index is not a general-purpose CMOS RAM byte.
    BadCenturyRegister(u8),
    /// The registers read as floating bus (`0xFF`) or the update flag never
    /// cleared.
    NotPresent,
    /// Two identical snapshots in a row could not be taken.
    Unstable,
}

static CMOS: SpinLock<()> = SpinLock::new(());

/// Read clock register `index` (caller holds [`CMOS`]).
fn read_reg(index: u8) -> u8 {
    debug_assert!(index <= reg::RAM_LAST && index != 0x0C && index != 0x0D);
    // SAFETY: 0x70/0x71 are the CMOS RTC index/data ports, owned by the frame
    // and serialised by `CMOS`. Every caller passes a clock register
    // (0x00..=0x0B) or a validated CMOS RAM index (0x0E..=0x7F): bit 7 (NMI
    // disable) stays clear and status C (which acknowledges interrupts) is
    // never selected, so the access only returns a byte and touches no
    // memory.
    unsafe {
        port::outb(INDEX, index);
        port::inb(DATA)
    }
}

fn wait_update_done() -> bool {
    (0..UIP_SPINS).any(|_| read_reg(reg::STATUS_A) & STATUS_A_UIP == 0)
}

fn snapshot(century: Option<u8>) -> RtcRaw {
    RtcRaw {
        seconds: read_reg(reg::SECONDS),
        minutes: read_reg(reg::MINUTES),
        hours: read_reg(reg::HOURS),
        day: read_reg(reg::DAY),
        month: read_reg(reg::MONTH),
        year: read_reg(reg::YEAR),
        century: century.map(read_reg),
        status_b: read_reg(reg::STATUS_B),
    }
}

/// Take a consistent snapshot of the clock. `century` is the FADT CENTURY
/// field (a CMOS RAM index), if the firmware names one; it must lie in
/// [`reg::RAM_FIRST`]`..=`[`reg::RAM_LAST`].
pub fn read(century: Option<u8>) -> Result<RtcRaw, RtcError> {
    if let Some(c) = century
        && !(reg::RAM_FIRST..=reg::RAM_LAST).contains(&c)
    {
        return Err(RtcError::BadCenturyRegister(c));
    }
    let _guard = CMOS.lock();
    if read_reg(reg::STATUS_A) == 0xFF && read_reg(reg::STATUS_B) == 0xFF {
        return Err(RtcError::NotPresent);
    }
    for _ in 0..ATTEMPTS {
        if !wait_update_done() {
            return Err(RtcError::NotPresent);
        }
        let first = snapshot(century);
        if !wait_update_done() {
            return Err(RtcError::NotPresent);
        }
        if snapshot(century) == first {
            return Ok(first);
        }
    }
    Err(RtcError::Unstable)
}
