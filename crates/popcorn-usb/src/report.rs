//! HID report descriptors: a minimal, bounded item parser that keeps only
//! the Consumer page (`0x0C`) input fields of a report-protocol interface,
//! the page where dedicated assistant and media keys report.
//!
//! Understood items: Usage Page, Usage (2- or 4-byte extended), Usage
//! Minimum / Maximum, Logical Minimum / Maximum, Report Size / Count,
//! Report ID, Collection / End Collection and Input. Output, Feature and
//! the remaining global and local items are skipped (they do not move
//! input bits). Anything else is refused rather than guessed: long items,
//! Push / Pop, a truncated item, unbalanced or too deep collections, a zero
//! report ID, a report size beyond 32 bits, reports longer than
//! [`MAX_REPORT_BYTES`] or descriptors longer than [`MAX_REPORT_DESC`]. A
//! descriptor with no Consumer input field is refused too: there is nothing
//! to read on that interface.

use alloc::vec::Vec;

/// Longest report descriptor read (bytes).
pub const MAX_REPORT_DESC: usize = 1024;
/// Longest input report decoded (bytes, after the report ID).
pub const MAX_REPORT_BYTES: usize = 64;
/// Consumer fields kept per interface.
pub const MAX_FIELDS: usize = 16;
/// Usages kept per field (a range counts as one).
pub const MAX_USAGES: usize = 32;
/// Distinct report IDs per interface.
pub const MAX_REPORT_IDS: usize = 16;
/// Collection nesting.
const MAX_DEPTH: usize = 8;

/// HID usage pages.
pub mod page {
    /// Generic Desktop.
    pub const GENERIC_DESKTOP: u16 = 0x01;
    /// Keyboard / Keypad.
    pub const KEYBOARD: u16 = 0x07;
    /// Consumer.
    pub const CONSUMER: u16 = 0x0c;
}

/// Why a report descriptor was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReportError {
    /// Longer than [`MAX_REPORT_DESC`].
    TooLong,
    /// An item's data runs past the end.
    Truncated,
    /// A long item (`0xFE`), or Push / Pop.
    Unsupported,
    /// End Collection without a Collection, or a Collection left open.
    Unbalanced,
    /// Collections nested deeper than 8.
    TooDeep,
    /// Report Size 0 or above 32 bits, or a report ID of 0.
    BadValue,
    /// A report longer than [`MAX_REPORT_BYTES`], or too many fields,
    /// usages or report IDs.
    TooBig,
    /// No Consumer page input field.
    NoConsumerKeys,
}

/// The usages of a field.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Usages {
    /// Listed usages (Consumer page); the last one repeats for later slots.
    /// 0 stands for a usage of another page.
    List(Vec<u16>),
    /// Usage Minimum ..= Usage Maximum.
    Range(u16, u16),
}

impl Usages {
    /// The usage of slot / index `i` (0: none).
    fn get(&self, i: u32) -> u16 {
        match self {
            Usages::List(l) => l.get(i as usize).or(l.last()).copied().unwrap_or(0),
            Usages::Range(lo, hi) => {
                let u = u32::from(*lo) + i;
                if u <= u32::from(*hi) { u as u16 } else { 0 }
            }
        }
    }
}

/// One Consumer page input field.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Field {
    /// Report ID (0 when the descriptor uses none).
    pub report_id: u8,
    /// Bit offset in the report (after the report ID byte).
    pub offset: u32,
    /// Bits per value (1..=32).
    pub size: u8,
    /// Values.
    pub count: u16,
    /// Variable (one usage per value: pressed when non-zero) or array
    /// (each value an index into the usages).
    pub variable: bool,
    /// Logical Minimum.
    pub logical_min: i32,
    /// Logical Maximum.
    pub logical_max: i32,
    /// Its usages.
    pub usages: Usages,
}

impl Field {
    /// Raw value `i` of this field in `data` (`None` past the end).
    fn value(&self, data: &[u8], i: u16) -> Option<i64> {
        let start = u64::from(self.offset) + u64::from(i) * u64::from(self.size);
        let mut v = 0u64;
        for b in 0..u64::from(self.size) {
            let bit = start + b;
            let byte = *data.get(usize::try_from(bit / 8).ok()?)?;
            v |= u64::from((byte >> (bit % 8)) & 1) << b;
        }
        // Signed when the logical range is (HID: two's complement).
        if self.logical_min < 0 && self.size < 64 && v & (1 << (self.size - 1)) != 0 {
            Some(v as i64 - (1i64 << self.size))
        } else {
            Some(v as i64)
        }
    }

    /// The Consumer usages this field reports as held in `data` (a report
    /// without its ID byte), appended to `out`.
    pub fn held(&self, data: &[u8], out: &mut Vec<u16>) {
        let (lo, hi) = (i64::from(self.logical_min), i64::from(self.logical_max));
        for i in 0..self.count {
            let Some(v) = self.value(data, i) else { return };
            let usage = if self.variable {
                if v == 0 || v < lo || v > hi {
                    continue;
                }
                self.usages.get(u32::from(i))
            } else {
                if v < lo || v > hi {
                    continue; // out of range: no usage in this slot
                }
                self.usages.get((v - lo) as u32)
            };
            if usage != 0 && !out.contains(&usage) {
                out.push(usage);
            }
        }
    }
}

/// The Consumer page input fields of a report descriptor.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ConsumerMap {
    /// The reports start with a report ID byte.
    pub ids: bool,
    /// Its fields, in descriptor order.
    pub fields: Vec<Field>,
}

/// Item data as unsigned and sign-extended values.
fn item_data(d: &[u8]) -> (u32, i32) {
    let mut u = 0u32;
    for (i, &b) in d.iter().enumerate() {
        u |= u32::from(b) << (8 * i);
    }
    let s = match d.len() {
        1 => i32::from(d[0] as i8),
        2 => i32::from(u as u16 as i16),
        4 => u as i32,
        _ => 0,
    };
    (u, s)
}

/// A usage with its page (0 = the usage page current at the Input item).
type PageUsage = (u16, u16);

/// Parse a report descriptor; keep its Consumer page input fields.
pub fn parse_consumer(desc: &[u8]) -> Result<ConsumerMap, ReportError> {
    if desc.len() > MAX_REPORT_DESC {
        return Err(ReportError::TooLong);
    }
    // Global state.
    let (mut usage_page, mut lmin, mut lmax, mut size, mut count, mut id) = (0u16, 0i32, 0i32, 0u32, 0u32, 0u8);
    let mut lmax_raw = (0u32, 0usize);
    // Local state: (page or 0 = the page at the Input item, usage).
    let mut usages: Vec<PageUsage> = Vec::new();
    let (mut umin, mut umax): (Option<PageUsage>, Option<PageUsage>) = (None, None);
    let mut depth = 0usize;
    let mut uses_ids = false;
    // Input bits used so far per report ID.
    let mut bits: Vec<(u8, u32)> = Vec::new();
    let mut map = ConsumerMap::default();
    let mut at = 0usize;
    while at < desc.len() {
        let prefix = desc[at];
        if prefix == 0xfe {
            return Err(ReportError::Unsupported);
        }
        let n = match prefix & 3 {
            3 => 4,
            n => usize::from(n),
        };
        let data = desc.get(at + 1..at + 1 + n).ok_or(ReportError::Truncated)?;
        at += 1 + n;
        let (u, s) = item_data(data);
        let (kind, tag) = ((prefix >> 2) & 3, prefix >> 4);
        match (kind, tag) {
            // ---- main ----
            (0, 0x8) => {
                // Input.
                if size == 0 || size > 32 {
                    return Err(ReportError::BadValue);
                }
                let at_bits = match bits.iter_mut().find(|b| b.0 == id) {
                    Some(b) => b,
                    None => {
                        if bits.len() >= MAX_REPORT_IDS {
                            return Err(ReportError::TooBig);
                        }
                        bits.push((id, 0));
                        bits.last_mut().expect("pushed")
                    }
                };
                let offset = at_bits.1;
                let width = size.checked_mul(count).ok_or(ReportError::TooBig)?;
                at_bits.1 = offset.checked_add(width).ok_or(ReportError::TooBig)?;
                if at_bits.1 as usize > 8 * MAX_REPORT_BYTES {
                    return Err(ReportError::TooBig);
                }
                let constant = u & 1 != 0;
                let variable = u & 2 != 0;
                let on_page = |p: u16| if p == 0 { usage_page } else { p };
                let list: Vec<u16> =
                    usages.iter().map(|&(p, x)| if on_page(p) == page::CONSUMER { x } else { 0 }).collect();
                let range = match (umin, umax) {
                    (Some((p1, lo)), Some((p2, hi)))
                        if on_page(p1) == page::CONSUMER && on_page(p2) == page::CONSUMER =>
                    {
                        Some((lo, hi))
                    }
                    _ => None,
                };
                let field_usages = if let Some((lo, hi)) = range {
                    Some(Usages::Range(lo, hi.max(lo)))
                } else if list.iter().any(|&x| x != 0) {
                    Some(Usages::List(list))
                } else {
                    None
                };
                if let Some(field_usages) = field_usages
                    && !constant
                    && count > 0
                {
                    if map.fields.len() >= MAX_FIELDS {
                        return Err(ReportError::TooBig);
                    }
                    // A maximum below a non-negative minimum was meant
                    // unsigned (e.g. 0xFF in one byte).
                    let lmax = if lmin >= 0 && lmax < lmin { lmax_raw.0 as i32 } else { lmax };
                    map.fields.push(Field {
                        report_id: id,
                        offset,
                        size: size as u8,
                        count: count as u16,
                        variable,
                        logical_min: lmin,
                        logical_max: lmax,
                        usages: field_usages,
                    });
                }
                usages.clear();
                (umin, umax) = (None, None);
            }
            (0, 0x9) | (0, 0xb) => {
                // Output, Feature: their own reports.
                usages.clear();
                (umin, umax) = (None, None);
            }
            (0, 0xa) => {
                depth += 1;
                if depth > MAX_DEPTH {
                    return Err(ReportError::TooDeep);
                }
                usages.clear();
                (umin, umax) = (None, None);
            }
            (0, 0xc) => {
                depth = depth.checked_sub(1).ok_or(ReportError::Unbalanced)?;
                usages.clear();
                (umin, umax) = (None, None);
            }
            // ---- global ----
            (1, 0x0) => usage_page = u as u16,
            (1, 0x1) => lmin = s,
            (1, 0x2) => {
                lmax = s;
                lmax_raw = (u, n);
            }
            (1, 0x7) => size = u,
            (1, 0x8) => {
                if u == 0 || u > 0xff {
                    return Err(ReportError::BadValue);
                }
                id = u as u8;
                uses_ids = true;
            }
            (1, 0x9) => {
                if u > 0xffff {
                    return Err(ReportError::TooBig);
                }
                count = u;
            }
            (1, 0xa) | (1, 0xb) => return Err(ReportError::Unsupported),
            // ---- local ----
            (2, 0x0) => {
                if usages.len() >= MAX_USAGES {
                    return Err(ReportError::TooBig);
                }
                usages.push(if n == 4 { ((u >> 16) as u16, u as u16) } else { (0, u as u16) });
            }
            (2, 0x1) => umin = Some(if n == 4 { ((u >> 16) as u16, u as u16) } else { (0, u as u16) }),
            (2, 0x2) => umax = Some(if n == 4 { ((u >> 16) as u16, u as u16) } else { (0, u as u16) }),
            _ => {}
        }
    }
    if depth != 0 {
        return Err(ReportError::Unbalanced);
    }
    if uses_ids && bits.iter().any(|b| b.0 == 0 && b.1 > 0) {
        // Input bits before the first Report ID in a descriptor that has
        // IDs: no way to tell those reports apart.
        return Err(ReportError::BadValue);
    }
    if map.fields.is_empty() {
        return Err(ReportError::NoConsumerKeys);
    }
    map.ids = uses_ids;
    Ok(map)
}
