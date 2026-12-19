//! User segments: Linux's `struct user_desc` (`set_thread_area`,
//! `modify_ldt`), the descriptors built from it, and the checks that make
//! every segment load the frame performs in Ring 0 (and every `IRETQ` to
//! Ring 3) fault-free.
//!
//! Ring 3 may use three kinds of descriptors besides the fixed GDT entries
//! (`0x23` 32-bit code, `0x2b` data, `0x33` 64-bit code):
//!
//! * three per-thread **TLS** slots (GDT entries 12..=14, selectors `0x63`,
//!   `0x6b`, `0x73`), as on Linux, set by `set_thread_area` (what Wine's
//!   WoW64 code uses for the 32-bit `%fs` TEB);
//! * a per-process **LDT** of at most [`LDT_ENTRIES`] entries
//!   (`modify_ldt`).
//!
//! Every descriptor either is empty (all zero) or describes a present-or-not
//! **DPL-3, 32-bit, data** segment ([`Descriptor`] can be built only from a
//! validated [`UserDesc`]). Code segments are refused (Linux refuses them
//! for TLS slots; the LDT refusal is Aetherion's), so CS in Ring 3 is always
//! `0x23` or `0x33`. 16-bit segments are refused, so no 16-bit stack exists
//! and an `IRETQ` can never leave bits 16..31 of the kernel's RSP in a user
//! ESP (the leak Linux needs "espfix64" for).
//!
//! [`check`] decides whether a selector may be loaded into a data segment
//! register or SS, from the same descriptors the CPU would read (the
//! entering CPU's copies, which only that CPU writes, with interrupts off),
//! so a load the frame makes after the check cannot fault.

/// Entries of a process LDT (Linux allows 8192; Wine's WoW64 needs none).
pub const LDT_ENTRIES: usize = 512;

/// Linux `struct user_desc` (16 bytes: `entry_number`, `base_addr`,
/// `limit`, then the flag bit-field).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UserDesc {
    /// Slot (GDT index for TLS, -1 = pick a free one; LDT index).
    pub entry_number: u32,
    /// Segment base (32 bits).
    pub base_addr: u32,
    /// Segment limit (20 bits used).
    pub limit: u32,
    /// `seg_32bit:1, contents:2, read_exec_only:1, limit_in_pages:1,
    /// seg_not_present:1, useable:1, lm:1` (bit 0 first).
    pub flags: u32,
}

/// `user_desc` flag bits.
#[allow(missing_docs)]
pub mod flag {
    pub const SEG_32BIT: u32 = 1 << 0;
    pub const CONTENTS_SHIFT: u32 = 1;
    pub const READ_EXEC_ONLY: u32 = 1 << 3;
    pub const LIMIT_IN_PAGES: u32 = 1 << 4;
    pub const SEG_NOT_PRESENT: u32 = 1 << 5;
    pub const USEABLE: u32 = 1 << 6;
    pub const LM: u32 = 1 << 7;
}

/// Size of a `struct user_desc`.
pub const USER_DESC_BYTES: usize = 16;

impl UserDesc {
    /// Decode the 16-byte user structure.
    pub fn from_bytes(b: &[u8; USER_DESC_BYTES]) -> Self {
        let w = |i: usize| u32::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]]);
        Self { entry_number: w(0), base_addr: w(4), limit: w(8), flags: w(12) }
    }

    /// Encode the 16-byte user structure.
    pub fn to_bytes(&self) -> [u8; USER_DESC_BYTES] {
        let mut b = [0u8; USER_DESC_BYTES];
        for (i, v) in [self.entry_number, self.base_addr, self.limit, self.flags].into_iter().enumerate() {
            b[4 * i..4 * i + 4].copy_from_slice(&v.to_le_bytes());
        }
        b
    }

    fn contents(&self) -> u32 {
        (self.flags >> flag::CONTENTS_SHIFT) & 3
    }

    fn has(&self, f: u32) -> bool {
        self.flags & f != 0
    }

    /// Linux's `LDT_empty`: the "no segment" encoding.
    fn is_ldt_empty(&self) -> bool {
        self.base_addr == 0 && self.limit == 0 && self.flags & 0x7f == flag::READ_EXEC_ONLY | flag::SEG_NOT_PRESENT
    }

    /// Linux's `LDT_zero`: every field 0 (also means "no segment").
    fn is_zero(&self) -> bool {
        self.base_addr == 0 && self.limit == 0 && self.flags & 0xff == 0
    }
}

/// A descriptor the frame accepts in a TLS slot or the LDT: empty, or a
/// DPL-3 32-bit data segment (accessed bit set, so the CPU never writes it).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Descriptor(u64);

/// Why a [`UserDesc`] was refused (`EINVAL`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DescError {
    /// Code, 16-bit, conforming or (for TLS) not-present segments, or a bad
    /// slot.
    Invalid,
    /// `set_thread_area` with entry -1 and no free slot (`ESRCH`).
    NoFreeSlot,
}

impl Descriptor {
    /// The empty descriptor.
    pub const EMPTY: Self = Self(0);

    /// Linux's `fill_ldt` (data segments only; `contents` 0 or 1).
    fn fill(d: &UserDesc, avl: bool) -> Self {
        let (base, limit) = (u64::from(d.base_addr), u64::from(d.limit));
        let mut ty = u64::from(!d.has(flag::READ_EXEC_ONLY)) << 1; // writable
        ty |= u64::from(d.contents()) << 2; // expand-down
        ty |= 1; // accessed
        let access = ty | (1 << 4) | (3 << 5) | (u64::from(!d.has(flag::SEG_NOT_PRESENT)) << 7);
        let flags = (u64::from(avl && d.has(flag::USEABLE)))
            | (u64::from(d.has(flag::LM)) << 1)
            | (u64::from(d.has(flag::SEG_32BIT)) << 2)
            | (u64::from(d.has(flag::LIMIT_IN_PAGES)) << 3);
        Self(
            (limit & 0xFFFF)
                | ((base & 0xFF_FFFF) << 16)
                | (access << 40)
                | (((limit >> 16) & 0xF) << 48)
                | (flags << 52)
                | (((base >> 24) & 0xFF) << 56),
        )
    }

    /// A TLS slot (`set_thread_area`), with Linux's `tls_desc_okay`: empty
    /// / all-zero clears it; otherwise a present 32-bit data segment.
    pub fn tls(d: &UserDesc) -> Result<Self, DescError> {
        if d.is_ldt_empty() || d.is_zero() {
            return Ok(Self::EMPTY);
        }
        if !d.has(flag::SEG_32BIT) || d.contents() > 1 || d.has(flag::SEG_NOT_PRESENT) {
            return Err(DescError::Invalid);
        }
        Ok(Self::fill(d, true))
    }

    /// An LDT entry (`modify_ldt` write: `oldmode` is function 1, else
    /// 0x11), as Linux's `write_ldt` but refusing code (`contents` >= 2) and
    /// 16-bit segments.
    pub fn ldt(d: &UserDesc, oldmode: bool) -> Result<Self, DescError> {
        if d.entry_number as usize >= LDT_ENTRIES {
            return Err(DescError::Invalid);
        }
        if (oldmode && d.base_addr == 0 && d.limit == 0) || d.is_ldt_empty() {
            return Ok(Self::EMPTY);
        }
        if d.contents() > 1 || !d.has(flag::SEG_32BIT) {
            return Err(DescError::Invalid);
        }
        Ok(Self::fill(d, !oldmode))
    }

    /// Re-wrap a raw entry taken from an LDT (which only ever holds
    /// descriptors built here).
    pub(crate) const fn from_raw_ldt(raw: u64) -> Self {
        Self(raw)
    }

    /// Raw 8-byte descriptor.
    pub const fn raw(self) -> u64 {
        self.0
    }

    /// Whether the slot is empty.
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Linux's `fill_user_desc` (`get_thread_area`).
    pub fn to_user(self, entry: u32) -> UserDesc {
        let e = self.0;
        let base = ((e >> 16) & 0xFF_FFFF) | (((e >> 56) & 0xFF) << 24);
        let limit = (e & 0xFFFF) | (((e >> 48) & 0xF) << 16);
        let ty = (e >> 40) & 0xF;
        let (p, avl, l, d, g) = ((e >> 47) & 1, (e >> 52) & 1, (e >> 53) & 1, (e >> 54) & 1, (e >> 55) & 1);
        let flags = d as u32
            | ((ty >> 2) as u32) << flag::CONTENTS_SHIFT
            | (u32::from(ty & 2 == 0) << 3)
            | ((g as u32) << 4)
            | (u32::from(p == 0) << 5)
            | ((avl as u32) << 6)
            | ((l as u32) << 7);
        UserDesc { entry_number: entry, base_addr: base as u32, limit: limit as u32, flags }
    }
}

/// What a selector is checked for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Use {
    /// DS, ES, FS or GS (null allowed).
    Data,
    /// SS for an `IRETQ` to Ring 3 (never null).
    Stack,
}

/// Whether the raw descriptor `d` may be loaded for `u` from Ring 0 with
/// RPL 3 and then used in Ring 3 (present, code/data, DPL 3; data or
/// readable code for [`Use::Data`]; a writable 32-bit data segment for
/// [`Use::Stack`]).
pub const fn descriptor_ok(d: u64, u: Use) -> bool {
    let access = (d >> 40) & 0xFF;
    let present = access & 0x80 != 0;
    let code_data = access & 0x10 != 0;
    let dpl3 = (access >> 5) & 3 == 3;
    let code = access & 0x08 != 0;
    let rw = access & 0x02 != 0; // code: readable, data: writable
    let big = (d >> 54) & 1 != 0;
    if !(present && code_data && dpl3) {
        return false;
    }
    match u {
        Use::Data => !code || rw,
        Use::Stack => !code && rw && big,
    }
}

/// Whether `sel` may be loaded for `u`: null (data registers only), or an
/// RPL-3 selector whose descriptor passes [`descriptor_ok`]. `gdt(i)` and
/// `ldt(i)` give the descriptors the CPU would read (the frame's copies).
pub fn check(sel: u16, u: Use, gdt: impl Fn(usize) -> u64, ldt: impl Fn(usize) -> u64) -> bool {
    if sel & !3 == 0 {
        return u == Use::Data;
    }
    if sel & 3 != 3 {
        return false;
    }
    let index = usize::from(sel >> 3);
    let d = if sel & 4 != 0 {
        if index >= LDT_ENTRIES {
            return false;
        }
        ldt(index)
    } else {
        if index >= crate::gdt::GDT_ENTRIES {
            return false;
        }
        gdt(index)
    };
    descriptor_ok(d, u)
}

/// Whether loading `sel` reads a descriptor Ring 3 can change (an LDT
/// entry or a TLS slot): such a selector is reloaded on every entry, even
/// when the register already holds the same value.
pub const fn is_dynamic(sel: u16) -> bool {
    let index = sel >> 3;
    sel & 4 != 0 || (index >= crate::gdt::selector::TLS_MIN && index < crate::gdt::selector::TLS_MIN + 3)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gdt::{self, selector};

    fn data(base: u32, limit: u32) -> UserDesc {
        UserDesc { entry_number: u32::MAX, base_addr: base, limit, flags: flag::SEG_32BIT | flag::USEABLE }
    }

    #[test]
    fn user_desc_round_trips_bytes() {
        let d = UserDesc { entry_number: 12, base_addr: 0x1234_5678, limit: 0xfffff, flags: 0x51 };
        assert_eq!(UserDesc::from_bytes(&d.to_bytes()), d);
        assert_eq!(&d.to_bytes()[..4], &12u32.to_le_bytes());
    }

    #[test]
    fn tls_descriptors_follow_linux() {
        // Wine's 32-bit %fs TEB: base, one page, 32-bit, present, useable.
        let teb = Descriptor::tls(&data(0x7ffd_e000, 0xfff)).unwrap();
        assert!(descriptor_ok(teb.raw(), Use::Data));
        assert!(descriptor_ok(teb.raw(), Use::Stack), "writable 32-bit data");
        let back = teb.to_user(12);
        assert_eq!((back.entry_number, back.base_addr, back.limit), (12, 0x7ffd_e000, 0xfff));
        assert_eq!(back.flags, flag::SEG_32BIT | flag::USEABLE);
        // Raw encoding: present, DPL 3, data, writable, accessed; D=1, AVL.
        assert_eq!((teb.raw() >> 40) & 0xff, 0xf3);
        assert_eq!((teb.raw() >> 52) & 0xf, 0x5);
        // Empty / zero clear the slot; get_thread_area reports LDT_empty.
        let empty = UserDesc { flags: flag::READ_EXEC_ONLY | flag::SEG_NOT_PRESENT, ..UserDesc::default() };
        assert_eq!(Descriptor::tls(&empty), Ok(Descriptor::EMPTY));
        assert_eq!(Descriptor::tls(&UserDesc::default()), Ok(Descriptor::EMPTY));
        assert_eq!(Descriptor::EMPTY.to_user(13).flags, flag::READ_EXEC_ONLY | flag::SEG_NOT_PRESENT);
        // tls_desc_okay: no 16-bit, no code, no not-present segment.
        let mut d = data(0x1000, 0xff);
        d.flags &= !flag::SEG_32BIT;
        assert_eq!(Descriptor::tls(&d), Err(DescError::Invalid));
        for contents in [2, 3] {
            let d = UserDesc { flags: flag::SEG_32BIT | (contents << flag::CONTENTS_SHIFT), ..data(0x1000, 0xff) };
            assert_eq!(Descriptor::tls(&d), Err(DescError::Invalid), "code contents {contents}");
        }
        let d = UserDesc { flags: flag::SEG_32BIT | flag::SEG_NOT_PRESENT, ..data(0x1000, 0xff) };
        assert_eq!(Descriptor::tls(&d), Err(DescError::Invalid));
    }

    #[test]
    fn ldt_descriptors_refuse_code_and_16_bit() {
        let mut d = data(0x2000_0000, 0xfff);
        d.entry_number = 0;
        let e = Descriptor::ldt(&d, false).unwrap();
        assert!(descriptor_ok(e.raw(), Use::Data));
        assert_eq!(e.to_user(0).base_addr, 0x2000_0000);
        // Old mode (function 1) drops AVL; base 0 + limit 0 clears.
        assert_eq!(Descriptor::ldt(&d, true).unwrap().to_user(0).flags & flag::USEABLE, 0);
        assert_eq!(Descriptor::ldt(&UserDesc { entry_number: 3, ..UserDesc::default() }, true), Ok(Descriptor::EMPTY));
        // A read-only, expand-down or not-present data segment is fine...
        let ro = UserDesc { flags: d.flags | flag::READ_EXEC_ONLY, ..d };
        let ro = Descriptor::ldt(&ro, false).unwrap();
        assert!(descriptor_ok(ro.raw(), Use::Data) && !descriptor_ok(ro.raw(), Use::Stack));
        let down = UserDesc { flags: d.flags | (1 << flag::CONTENTS_SHIFT), ..d };
        assert!(Descriptor::ldt(&down, false).is_ok());
        let absent = UserDesc { flags: d.flags | flag::SEG_NOT_PRESENT, ..d };
        let absent = Descriptor::ldt(&absent, false).unwrap();
        assert!(!descriptor_ok(absent.raw(), Use::Data), "never loaded by the frame");
        // ...code, conforming code and 16-bit segments are not.
        for contents in [2, 3] {
            let c = UserDesc { flags: d.flags | (contents << flag::CONTENTS_SHIFT) | flag::SEG_NOT_PRESENT, ..d };
            assert_eq!(Descriptor::ldt(&c, false), Err(DescError::Invalid));
        }
        let small = UserDesc { flags: d.flags & !flag::SEG_32BIT, ..d };
        assert_eq!(Descriptor::ldt(&small, false), Err(DescError::Invalid));
        assert_eq!(
            Descriptor::ldt(&UserDesc { entry_number: LDT_ENTRIES as u32, ..d }, false),
            Err(DescError::Invalid)
        );
        assert_eq!(Descriptor::ldt(&UserDesc { entry_number: u32::MAX, ..d }, false), Err(DescError::Invalid));
    }

    #[test]
    fn selector_checks_match_the_tables() {
        let tls = Descriptor::tls(&data(0x5000, 0xfff)).unwrap().raw();
        let ldt0 = Descriptor::ldt(&UserDesc { entry_number: 0, ..data(0x6000, 0xfff) }, false).unwrap().raw();
        let image = gdt::build_gdt(0x1000, 0x2000);
        let g = |i: usize| if i == usize::from(selector::TLS_MIN) { tls } else { image[i] };
        let l = |i: usize| if i == 0 { ldt0 } else { 0 };
        let ok = |sel: u16, u: Use| check(sel, u, g, l);
        // Fixed user segments.
        assert!(ok(selector::USER_DATA, Use::Data) && ok(selector::USER_DATA, Use::Stack));
        assert!(ok(selector::USER_CODE32, Use::Data), "readable code into DS is legal");
        assert!(!ok(selector::USER_CODE32, Use::Stack) && !ok(selector::USER_CODE, Use::Stack));
        // Null: data registers only.
        assert!(ok(0, Use::Data) && ok(3, Use::Data) && !ok(0, Use::Stack));
        // Kernel and system descriptors, wrong RPL, out of range: never.
        for sel in [0x08 | 3, 0x10 | 3, selector::TSS | 3, selector::LDT | 3, 0x18 | 3, 0x38 | 3, 0x58 | 3] {
            assert!(!ok(sel, Use::Data), "{sel:#x}");
        }
        assert!(!ok(selector::USER_DATA & !3, Use::Data), "RPL 0");
        assert!(!ok(((gdt::GDT_ENTRIES as u16) << 3) | 3, Use::Data));
        // TLS and LDT.
        assert!(ok(0x63, Use::Data) && ok(0x63, Use::Stack));
        assert!(!ok(0x6b, Use::Data), "empty TLS slot");
        assert!(ok(0x07, Use::Data) && !ok(0x0f, Use::Data));
        assert!(!ok(((LDT_ENTRIES as u16) << 3) | 7, Use::Data));
        assert!(is_dynamic(0x63) && is_dynamic(0x73) && is_dynamic(0x07));
        assert!(!is_dynamic(selector::USER_DATA) && !is_dynamic(0) && !is_dynamic(0x7b));
    }

    #[test]
    fn no_sixteen_bit_stack_ever_passes() {
        // A hand-made 16-bit writable DPL-3 data descriptor (B = 0).
        let d16 = Descriptor::fill(&UserDesc { flags: 0, ..data(0, 0xffff) }, false).raw();
        assert!(descriptor_ok(d16, Use::Data));
        assert!(!descriptor_ok(d16, Use::Stack), "espfix: no 16-bit SS");
    }
}
