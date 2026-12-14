//! HID report descriptors: a minimal, bounded item parser for
//! report-protocol interfaces. It keeps two things:
//!
//! - the Consumer page (`0x0C`) input fields ([`parse_consumer`]), the page
//!   where dedicated assistant and media keys report;
//! - a pointer's layout ([`parse_mouse`]): where the buttons, the relative
//!   X / Y and the wheel sit in one input report (after its report ID, if
//!   the descriptor uses IDs). Gaming and wireless mice often send report
//!   protocol whatever SET_PROTOCOL asked for, with a leading report ID
//!   and 12- or 16-bit axes: decoding those as the 3-byte boot layout turns
//!   the buttons into X and X into Y.
//!
//! Understood items: Usage Page, Usage (2- or 4-byte extended), Usage
//! Minimum / Maximum, Logical Minimum / Maximum, Report Size / Count,
//! Report ID, Collection / End Collection and Input. Output, Feature and
//! the remaining global and local items are skipped (they do not move
//! input bits). Anything else is refused rather than guessed: long items,
//! Push / Pop, a truncated item, unbalanced or too deep collections, a zero
//! report ID, a report size beyond 32 bits, reports longer than the
//! parser's limit or descriptors longer than [`MAX_REPORT_DESC`]. A
//! descriptor with nothing to read is refused too (no Consumer input field;
//! no relative X and Y in one report).

use alloc::vec::Vec;

/// Longest report descriptor read (bytes; one page).
pub const MAX_REPORT_DESC: usize = 4096;
/// Longest input report decoded (bytes, after the report ID).
pub const MAX_REPORT_BYTES: usize = 64;
/// Consumer fields kept per interface.
pub const MAX_FIELDS: usize = 16;
/// Usages kept per field (a range counts as one).
pub const MAX_USAGES: usize = 32;
/// Distinct report IDs per interface (Consumer keys).
pub const MAX_REPORT_IDS: usize = 16;
/// Collection nesting.
const MAX_DEPTH: usize = 8;
/// Longest report a mouse interface may *describe* (bytes): vendor reports
/// beside the pointer's are skipped, not refused. The pointer's own fields
/// must still end within [`MAX_REPORT_BYTES`].
const MOUSE_DESCRIBED_BYTES: usize = 1024;
/// Mouse buttons read (Button page usages 1..=3: left, right, middle).
pub const MOUSE_BUTTONS: usize = 3;

/// HID usage pages.
pub mod page {
    /// Generic Desktop.
    pub const GENERIC_DESKTOP: u16 = 0x01;
    /// Keyboard / Keypad.
    pub const KEYBOARD: u16 = 0x07;
    /// Button.
    pub const BUTTON: u16 = 0x09;
    /// Consumer.
    pub const CONSUMER: u16 = 0x0c;
}

/// Generic Desktop usages.
pub mod usage {
    /// X.
    pub const X: u16 = 0x30;
    /// Y.
    pub const Y: u16 = 0x31;
    /// Wheel.
    pub const WHEEL: u16 = 0x38;
}

/// Input item flag bits.
mod flag {
    /// Constant (padding).
    pub const CONSTANT: u32 = 1;
    /// Variable (one usage per value) rather than array.
    pub const VARIABLE: u32 = 2;
    /// Relative rather than absolute.
    pub const RELATIVE: u32 = 4;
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
    /// A report longer than the parser's limit, or too many fields,
    /// usages or report IDs.
    TooBig,
    /// No Consumer page input field.
    NoConsumerKeys,
    /// No report with both a relative X and a relative Y input.
    NoPointer,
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

/// One value at a fixed place in a report.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Value {
    /// Bit offset in the report (after the report ID byte).
    pub offset: u32,
    /// Bits (1..=32).
    pub size: u8,
    /// Two's complement (the logical minimum is negative).
    pub signed: bool,
}

impl Value {
    /// Bit offset just past this value.
    fn end(&self) -> u32 {
        self.offset.saturating_add(u32::from(self.size))
    }

    /// The value in `data` (a report without its ID byte); `None` when it
    /// runs past the end.
    pub fn read(&self, data: &[u8]) -> Option<i64> {
        let mut v = 0u64;
        for b in 0..u64::from(self.size) {
            let bit = u64::from(self.offset) + b;
            let byte = *data.get(usize::try_from(bit / 8).ok()?)?;
            v |= u64::from((byte >> (bit % 8)) & 1) << b;
        }
        if self.signed && (1..64).contains(&self.size) && v & (1 << (self.size - 1)) != 0 {
            Some(v as i64 - (1i64 << self.size))
        } else {
            Some(v as i64)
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
        // Signed when the logical range is (HID: two's complement).
        Value { offset: u32::try_from(start).ok()?, size: self.size, signed: self.logical_min < 0 }.read(data)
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

/// Where a mouse's input sits in its pointer report.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MouseMap {
    /// The reports start with a report ID byte.
    pub ids: bool,
    /// The pointer report's ID (0 when the descriptor uses none). Reports
    /// of other IDs (a combo's keyboard, vendor reports) are not the
    /// pointer's.
    pub report_id: u8,
    /// Left, right and middle button (Button page usages 1..=3).
    pub buttons: [Option<Value>; MOUSE_BUTTONS],
    /// Relative X.
    pub x: Value,
    /// Relative Y.
    pub y: Value,
    /// Relative wheel, if there is one.
    pub wheel: Option<Value>,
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

/// One Input main item as the walker hands it over: usage pages resolved,
/// a logical maximum meant unsigned already corrected.
struct Input<'a> {
    report_id: u8,
    /// Bit offset in the report (after the report ID byte).
    offset: u32,
    size: u32,
    count: u32,
    flags: u32,
    logical_min: i32,
    logical_max: i32,
    /// Listed usages, in order.
    usages: &'a [PageUsage],
    /// Usage Minimum ..= Usage Maximum.
    range: Option<(PageUsage, PageUsage)>,
}

/// Walk a report descriptor, handing every Input item to `on_input`;
/// returns whether the reports carry report IDs. No report may be longer
/// than `max_report_bytes`, and no more than `max_ids` report IDs may carry
/// input.
fn walk(
    desc: &[u8],
    max_report_bytes: usize,
    max_ids: usize,
    mut on_input: impl FnMut(&Input<'_>) -> Result<(), ReportError>,
) -> Result<bool, ReportError> {
    if desc.len() > MAX_REPORT_DESC {
        return Err(ReportError::TooLong);
    }
    // Global state.
    let (mut usage_page, mut lmin, mut lmax, mut size, mut count, mut id) = (0u16, 0i32, 0i32, 0u32, 0u32, 0u8);
    let mut lmax_raw = 0u32;
    // Local state: (page or 0 = the page at the Input item, usage).
    let mut usages: Vec<PageUsage> = Vec::new();
    let (mut umin, mut umax): (Option<PageUsage>, Option<PageUsage>) = (None, None);
    let mut resolved: Vec<PageUsage> = Vec::new();
    let mut depth = 0usize;
    let mut uses_ids = false;
    // Input bits used so far per report ID.
    let mut bits: Vec<(u8, u32)> = Vec::new();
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
                        if bits.len() >= max_ids {
                            return Err(ReportError::TooBig);
                        }
                        bits.push((id, 0));
                        bits.last_mut().expect("pushed")
                    }
                };
                let offset = at_bits.1;
                let width = size.checked_mul(count).ok_or(ReportError::TooBig)?;
                at_bits.1 = offset.checked_add(width).ok_or(ReportError::TooBig)?;
                if at_bits.1 as usize > 8 * max_report_bytes {
                    return Err(ReportError::TooBig);
                }
                let on_page = |(p, x): PageUsage| (if p == 0 { usage_page } else { p }, x);
                resolved.clear();
                resolved.extend(usages.iter().map(|&pu| on_page(pu)));
                // A maximum below a non-negative minimum was meant
                // unsigned (e.g. 0xFF in one byte).
                let logical_max = if lmin >= 0 && lmax < lmin { lmax_raw as i32 } else { lmax };
                on_input(&Input {
                    report_id: id,
                    offset,
                    size,
                    count,
                    flags: u,
                    logical_min: lmin,
                    logical_max,
                    usages: &resolved,
                    range: umin.zip(umax).map(|(lo, hi)| (on_page(lo), on_page(hi))),
                })?;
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
                lmax_raw = u;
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
    Ok(uses_ids)
}

/// Parse a report descriptor; keep its Consumer page input fields.
pub fn parse_consumer(desc: &[u8]) -> Result<ConsumerMap, ReportError> {
    let mut map = ConsumerMap::default();
    map.ids = walk(desc, MAX_REPORT_BYTES, MAX_REPORT_IDS, |it| {
        let list: Vec<u16> = it.usages.iter().map(|&(p, x)| if p == page::CONSUMER { x } else { 0 }).collect();
        let range = match it.range {
            Some(((p1, lo), (p2, hi))) if p1 == page::CONSUMER && p2 == page::CONSUMER => Some((lo, hi)),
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
            && it.flags & flag::CONSTANT == 0
            && it.count > 0
        {
            if map.fields.len() >= MAX_FIELDS {
                return Err(ReportError::TooBig);
            }
            map.fields.push(Field {
                report_id: it.report_id,
                offset: it.offset,
                size: it.size as u8,
                count: it.count as u16,
                variable: it.flags & flag::VARIABLE != 0,
                logical_min: it.logical_min,
                logical_max: it.logical_max,
                usages: field_usages,
            });
        }
        Ok(())
    })?;
    if map.fields.is_empty() {
        return Err(ReportError::NoConsumerKeys);
    }
    Ok(map)
}

/// Pointer fields found so far in one report.
#[derive(Clone, Copy, Default)]
struct PointerReport {
    id: u8,
    buttons: [Option<Value>; MOUSE_BUTTONS],
    x: Option<Value>,
    y: Option<Value>,
    wheel: Option<Value>,
}

/// Parse a mouse interface's report descriptor: the first report (in
/// descriptor order) holding both a relative Generic Desktop X and Y input
/// is the pointer's; its Button 1..=3 and relative Wheel inputs are read
/// with them. Array fields, constant fields and absolute axes (tablets,
/// touch screens) are not read.
pub fn parse_mouse(desc: &[u8]) -> Result<MouseMap, ReportError> {
    let mut reports: Vec<PointerReport> = Vec::new();
    let ids = walk(desc, MOUSE_DESCRIBED_BYTES, usize::from(u8::MAX), |it| {
        if it.flags & (flag::CONSTANT | flag::VARIABLE) != flag::VARIABLE {
            return Ok(());
        }
        let relative = it.flags & flag::RELATIVE != 0;
        let signed = it.logical_min < 0;
        let size = it.size as u8;
        for i in 0..it.count {
            // Listed usages first (the last one repeats only when there is
            // no range after it), then the range.
            let n = it.usages.len() as u32;
            let slot = if i < n {
                Some(it.usages[i as usize])
            } else if let Some(((p, lo), (p2, hi))) = it.range {
                let u = u32::from(lo) + (i - n);
                (p == p2 && u <= u32::from(hi)).then_some((p, u as u16))
            } else {
                it.usages.last().copied()
            };
            let Some((p, u)) = slot else { continue };
            let Some(offset) = it.size.checked_mul(i).and_then(|b| it.offset.checked_add(b)) else {
                return Err(ReportError::TooBig);
            };
            let v = Value { offset, size, signed };
            let r = match reports.iter_mut().position(|r| r.id == it.report_id) {
                Some(r) => r,
                None => {
                    reports.push(PointerReport { id: it.report_id, ..Default::default() });
                    reports.len() - 1
                }
            };
            let r = &mut reports[r];
            let place = match (p, u) {
                (page::GENERIC_DESKTOP, usage::X) if relative => &mut r.x,
                (page::GENERIC_DESKTOP, usage::Y) if relative => &mut r.y,
                (page::GENERIC_DESKTOP, usage::WHEEL) if relative => &mut r.wheel,
                (page::BUTTON, b @ 1..=3) => &mut r.buttons[usize::from(b - 1)],
                _ => continue,
            };
            // The first field with a usage wins.
            place.get_or_insert(v);
        }
        Ok(())
    })?;
    let r = reports.iter().find(|r| r.x.is_some() && r.y.is_some()).ok_or(ReportError::NoPointer)?;
    let (x, y) = (r.x.expect("found"), r.y.expect("found"));
    // Everything read must fit the report buffer the driver decodes.
    let end = [Some(x), Some(y), r.wheel].into_iter().chain(r.buttons).flatten().map(|v| v.end()).max().unwrap_or(0);
    if end as usize > 8 * MAX_REPORT_BYTES {
        return Err(ReportError::TooBig);
    }
    Ok(MouseMap { ids, report_id: r.id, buttons: r.buttons, x, y, wheel: r.wheel })
}
