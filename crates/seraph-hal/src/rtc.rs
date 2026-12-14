//! Wall-clock policy over the frame's CMOS RTC snapshot.
//!
//! [`decode`] turns a raw [`RtcRaw`] (BCD or binary, 12- or 24-hour, with or
//! without a FADT century register) into a validated UTC [`DateTime`];
//! anything out of range is refused rather than guessed. The calendar maths
//! ([`DateTime::unix_seconds`], [`DateTime::from_unix`]) is the proleptic
//! Gregorian day count, valid for every year the RTC can hold.
//!
//! PC firmware keeps the CMOS clock in UTC on machines that run Linux and in
//! local time on machines that run Windows; Aetherion treats it as UTC (as
//! Linux does) and says so when it reports the time.

use core::fmt;

use seraph_frame::rtc::{RtcRaw, STATUS_B_24H, STATUS_B_BINARY};

/// A calendar date and time of day (UTC).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[allow(missing_docs)]
pub struct DateTime {
    pub year: u16,
    pub month: u8,
    pub day: u8,
    pub hour: u8,
    pub minute: u8,
    pub second: u8,
}

/// Why a snapshot was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RtcDecodeError {
    /// A BCD register held a nibble above 9.
    BadBcd,
    /// A field is out of range (month 13, hour 25, February 30th...).
    OutOfRange,
}

/// How the clock stores its values (for reporting).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RtcMode {
    /// Binary instead of BCD.
    pub binary: bool,
    /// 24-hour instead of 12-hour.
    pub hour24: bool,
}

impl RtcMode {
    /// Mode bits of status register B.
    pub fn from_status_b(status_b: u8) -> Self {
        Self { binary: status_b & STATUS_B_BINARY != 0, hour24: status_b & STATUS_B_24H != 0 }
    }
}

impl fmt::Display for RtcMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(if self.binary { "binary" } else { "BCD" })?;
        f.write_str(if self.hour24 { ", 24h" } else { ", 12h" })
    }
}

/// Packed BCD (`0x59` = 59) to binary.
pub fn bcd(v: u8) -> Option<u8> {
    let (hi, lo) = (v >> 4, v & 0xf);
    (hi <= 9 && lo <= 9).then_some(hi * 10 + lo)
}

/// Gregorian leap year.
pub fn is_leap(year: u32) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

/// Days in `month` (1..=12) of `year`; 0 for an invalid month.
pub fn days_in_month(year: u32, month: u8) -> u8 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap(year) => 29,
        2 => 28,
        _ => 0,
    }
}

/// Decode a snapshot. Without a usable century register the year is taken
/// to be 20YY (the CMOS clock only holds two digits).
pub fn decode(raw: &RtcRaw) -> Result<DateTime, RtcDecodeError> {
    let mode = RtcMode::from_status_b(raw.status_b);
    let conv = |v: u8| if mode.binary { Ok(v) } else { bcd(v).ok_or(RtcDecodeError::BadBcd) };
    let second = conv(raw.seconds)?;
    let minute = conv(raw.minutes)?;
    let pm = !mode.hour24 && raw.hours & 0x80 != 0;
    let mut hour = conv(raw.hours & if mode.hour24 { 0xff } else { 0x7f })?;
    if !mode.hour24 {
        // 12 AM is midnight (0), 12 PM is noon (12).
        if !(1..=12).contains(&hour) {
            return Err(RtcDecodeError::OutOfRange);
        }
        hour = hour % 12 + if pm { 12 } else { 0 };
    }
    let day = conv(raw.day)?;
    let month = conv(raw.month)?;
    let yy = conv(raw.year)?;
    // A century register firmware does not maintain reads as 0 or garbage:
    // accept only 19, 20 or 21, else assume the 2000s.
    let century = raw.century.and_then(|c| conv(c).ok()).filter(|c| (19..=21).contains(c)).unwrap_or(20);
    if yy > 99 || second > 59 || minute > 59 || hour > 23 {
        return Err(RtcDecodeError::OutOfRange);
    }
    let year = u16::from(century) * 100 + u16::from(yy);
    if !(1..=12).contains(&month) || day == 0 || day > days_in_month(u32::from(year), month) {
        return Err(RtcDecodeError::OutOfRange);
    }
    Ok(DateTime { year, month, day, hour, minute, second })
}

/// Days from 1970-01-01 to `y-m-d` (proleptic Gregorian; negative before).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// `(year, month, day)` of day `z` since 1970-01-01.
fn civil_from_days(z: i64) -> (i64, u8, u8) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u8;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u8;
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}

impl DateTime {
    /// Seconds since 1970-01-01T00:00:00Z (0 for earlier dates).
    pub fn unix_seconds(&self) -> u64 {
        let days = days_from_civil(i64::from(self.year), i64::from(self.month), i64::from(self.day));
        let secs = days * 86_400 + i64::from(self.hour) * 3600 + i64::from(self.minute) * 60 + i64::from(self.second);
        u64::try_from(secs).unwrap_or(0)
    }

    /// The date and time `secs` seconds after 1970-01-01T00:00:00Z (years
    /// past 65535 saturate).
    pub fn from_unix(secs: u64) -> Self {
        let days = (secs / 86_400) as i64;
        let rem = secs % 86_400;
        let (y, month, day) = civil_from_days(days);
        Self {
            year: u16::try_from(y).unwrap_or(u16::MAX),
            month,
            day,
            hour: (rem / 3600) as u8,
            minute: (rem / 60 % 60) as u8,
            second: (rem % 60) as u8,
        }
    }
}

impl fmt::Display for DateTime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
            self.year, self.month, self.day, self.hour, self.minute, self.second
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `[second, minute, hour, day, month, year]` as the registers hold them.
    fn raw(regs: [u8; 6], century: Option<u8>, b: u8) -> RtcRaw {
        let [seconds, minutes, hours, day, month, year] = regs;
        RtcRaw { seconds, minutes, hours, day, month, year, century, status_b: b }
    }

    const BCD24: u8 = STATUS_B_24H;
    const BIN24: u8 = STATUS_B_24H | STATUS_B_BINARY;

    fn dt(year: u16, month: u8, day: u8, hour: u8, minute: u8, second: u8) -> DateTime {
        DateTime { year, month, day, hour, minute, second }
    }

    #[test]
    fn bcd_digits() {
        assert_eq!(bcd(0x00), Some(0));
        assert_eq!(bcd(0x59), Some(59));
        assert_eq!(bcd(0x99), Some(99));
        assert_eq!(bcd(0x5a), None);
        assert_eq!(bcd(0xa0), None);
        assert_eq!(bcd(0xff), None, "floating bus");
    }

    #[test]
    fn bcd_and_binary_agree() {
        let b = decode(&raw([0x07, 0x45, 0x23, 0x11, 0x12, 0x26], Some(0x20), BCD24)).unwrap();
        let n = decode(&raw([7, 45, 23, 11, 12, 26], Some(20), BIN24)).unwrap();
        assert_eq!(b, dt(2026, 12, 11, 23, 45, 7));
        assert_eq!(b, n);
        assert_eq!(b.to_string(), "2026-12-11 23:45:07");
        assert_eq!(RtcMode::from_status_b(BCD24).to_string(), "BCD, 24h");
        assert_eq!(RtcMode::from_status_b(STATUS_B_BINARY).to_string(), "binary, 12h");
    }

    #[test]
    fn twelve_hour_clock() {
        let at = |h: u8, b: u8| decode(&raw([0, 0, h, 1, 1, 0x26], None, b)).map(|d| d.hour);
        // BCD, 12h: 12 AM = 0, 1 AM = 1, 12 PM = 12, 11 PM = 23.
        assert_eq!(at(0x12, 0), Ok(0));
        assert_eq!(at(0x01, 0), Ok(1));
        assert_eq!(at(0x80 | 0x12, 0), Ok(12));
        assert_eq!(at(0x80 | 0x11, 0), Ok(23));
        // Binary, 12h.
        assert_eq!(at(0x80 | 7, STATUS_B_BINARY), Ok(19));
        // Hour 0 or 13 do not exist on a 12-hour clock.
        assert_eq!(at(0x00, 0), Err(RtcDecodeError::OutOfRange));
        assert_eq!(at(0x13, 0), Err(RtcDecodeError::OutOfRange));
        // In 24-hour mode bit 7 is not a PM flag: 0x80 | x is just invalid.
        assert_eq!(at(0x80 | 0x11, BCD24), Err(RtcDecodeError::OutOfRange));
        assert_eq!(at(0x80 | 0x11, BIN24), Err(RtcDecodeError::OutOfRange));
    }

    #[test]
    fn century_register() {
        let y = |c| decode(&raw([0, 0, 0, 1, 1, 0x99], c, BCD24)).map(|d| d.year);
        assert_eq!(y(Some(0x19)), Ok(1999));
        assert_eq!(y(Some(0x21)), Ok(2199));
        assert_eq!(y(None), Ok(2099));
        // Unmaintained century registers (0, 0xFF, nonsense) mean 20xx.
        assert_eq!(y(Some(0x00)), Ok(2099));
        assert_eq!(y(Some(0xff)), Ok(2099));
        assert_eq!(y(Some(0x35)), Ok(2099));
    }

    #[test]
    fn out_of_range_and_garbage() {
        let bad = [
            raw([0x60, 0, 0, 1, 1, 0x26], None, BCD24),                  // second 60
            raw([0, 0x60, 0, 1, 1, 0x26], None, BCD24),                  // minute 60
            raw([0, 0, 0x24, 1, 1, 0x26], None, BCD24),                  // hour 24
            raw([0, 0, 0, 0, 1, 0x26], None, BCD24),                     // day 0
            raw([0, 0, 0, 1, 0x13, 0x26], None, BCD24),                  // month 13
            raw([0, 0, 0, 0x30, 0x02, 0x24], None, BCD24),               // 2024-02-30
            raw([0, 0, 0, 0x29, 0x02, 0x25], None, BCD24),               // 2025-02-29
            raw([0, 0, 0, 0x31, 0x04, 0x26], None, BCD24),               // April 31st
            raw([0, 0, 0, 1, 1, 100], None, BIN24),                      // binary year 100
            raw([0xff, 0xff, 0xff, 0xff, 0xff, 0xff], Some(0xff), 0xff), // floating bus
        ];
        for r in bad {
            assert!(decode(&r).is_err(), "{r:?}");
        }
        assert!(decode(&raw([0, 0, 0, 0x29, 0x02, 0x24], None, BCD24)).is_ok(), "2024 is a leap year");
        assert!(decode(&raw([0, 0, 0, 0x29, 0x02, 0x00], Some(0x20), BCD24)).is_ok(), "2000 is a leap year");
        assert!(decode(&raw([0, 0, 0, 0x29, 0x02, 0x00], Some(0x21), BCD24)).is_err(), "2100 is not");
    }

    #[test]
    fn unix_time_round_trips() {
        assert_eq!(dt(1970, 1, 1, 0, 0, 0).unix_seconds(), 0);
        assert_eq!(dt(2026, 1, 1, 0, 0, 0).unix_seconds(), 1_767_225_600);
        assert_eq!(dt(2000, 2, 29, 12, 0, 0).unix_seconds(), 951_825_600);
        assert_eq!(dt(2038, 1, 19, 3, 14, 8).unix_seconds(), 1 << 31);
        assert_eq!(dt(1969, 12, 31, 23, 59, 59).unix_seconds(), 0, "clamped");
        for secs in [0, 59, 86_399, 86_400, 951_825_600, 1_767_225_600, 4_102_444_800, 1 << 33] {
            assert_eq!(DateTime::from_unix(secs).unix_seconds(), secs);
        }
        assert_eq!(DateTime::from_unix(1_798_761_599), dt(2026, 12, 31, 23, 59, 59));
        assert_eq!(DateTime::from_unix(1_798_761_600), dt(2027, 1, 1, 0, 0, 0));
        // Every day of a leap and a common year maps back to itself.
        let mut d = dt(2024, 1, 1, 0, 0, 0);
        for _ in 0..731 {
            let s = d.unix_seconds();
            assert_eq!(DateTime::from_unix(s), d);
            d = DateTime::from_unix(s + 86_400);
        }
        assert_eq!(d, dt(2026, 1, 1, 0, 0, 0));
    }
}
