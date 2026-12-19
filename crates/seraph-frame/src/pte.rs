//! Page-table entry encoding with W^X enforced by construction.

use crate::addr::PageSize;

/// Raw entry bits.
#[allow(missing_docs)]
pub mod bits {
    pub const PRESENT: u64 = 1 << 0;
    pub const WRITABLE: u64 = 1 << 1;
    pub const USER: u64 = 1 << 2;
    pub const PWT: u64 = 1 << 3;
    pub const PCD: u64 = 1 << 4;
    pub const ACCESSED: u64 = 1 << 5;
    pub const DIRTY: u64 = 1 << 6;
    /// PS at levels 2/3 (huge leaf); PAT at level 1.
    pub const HUGE: u64 = 1 << 7;
    pub const PAT_4K: u64 = 1 << 7;
    pub const GLOBAL: u64 = 1 << 8;
    pub const PAT_HUGE: u64 = 1 << 12;
    pub const NO_EXECUTE: u64 = 1 << 63;
    /// Physical address field (bits 12..52).
    pub const ADDR: u64 = 0x000f_ffff_ffff_f000;
}

/// Memory type, selected through the PAT layout in [`PAT_VALUE`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CacheMode {
    /// Normal RAM.
    WriteBack,
    /// Framebuffers.
    WriteCombining,
    /// MMIO.
    Uncached,
}

/// IA32_PAT programmed by the frame: PA0 WB, PA1 WT, PA2 UC-, PA3 UC,
/// PA4 WP, PA5 WC, PA6 UC, PA7 UC. Identical to what Limine sets (observed
/// at boot), so reprogramming it never changes the type of a live mapping.
pub const PAT_VALUE: u64 = 0x0000_0105_0007_0406;

impl CacheMode {
    /// PAT index (PAT:PCD:PWT) for this mode under [`PAT_VALUE`].
    pub const fn pat_index(self) -> u8 {
        match self {
            Self::WriteBack => 0,
            Self::Uncached => 3,
            Self::WriteCombining => 5,
        }
    }
}

/// Leaf permissions. There is deliberately no way to build a writable *and*
/// executable mapping: W^X holds by construction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PageFlags {
    writable: bool,
    executable: bool,
    cache: CacheMode,
}

impl PageFlags {
    /// R--, NX.
    pub const READ_ONLY: Self = Self { writable: false, executable: false, cache: CacheMode::WriteBack };
    /// RW-, NX.
    pub const READ_WRITE: Self = Self { writable: true, executable: false, cache: CacheMode::WriteBack };
    /// R-X.
    pub const READ_EXECUTE: Self = Self { writable: false, executable: true, cache: CacheMode::WriteBack };

    /// Same permissions with another memory type.
    pub const fn with_cache(self, cache: CacheMode) -> Self {
        Self { cache, ..self }
    }

    /// Writable?
    pub const fn writable(self) -> bool {
        self.writable
    }

    /// Executable?
    pub const fn executable(self) -> bool {
        self.executable
    }

    /// Memory type.
    pub const fn cache(self) -> CacheMode {
        self.cache
    }

    /// Short `rwx` string.
    pub const fn rwx(self) -> &'static str {
        match (self.writable, self.executable) {
            (false, false) => "r--",
            (true, false) => "rw-",
            (false, true) => "r-x",
            (true, true) => "rwx",
        }
    }
}

/// Encode a supervisor leaf entry mapping `pa` as `size`.
pub const fn encode_leaf(pa: u64, size: PageSize, flags: PageFlags) -> u64 {
    let mut e = (pa & bits::ADDR) | bits::PRESENT | bits::ACCESSED;
    if flags.writable {
        e |= bits::WRITABLE | bits::DIRTY;
    }
    if !flags.executable {
        e |= bits::NO_EXECUTE;
    }
    let pat = flags.cache.pat_index();
    if pat & 1 != 0 {
        e |= bits::PWT;
    }
    if pat & 2 != 0 {
        e |= bits::PCD;
    }
    let huge = !matches!(size, PageSize::Size4K);
    if pat & 4 != 0 {
        e |= if huge { bits::PAT_HUGE } else { bits::PAT_4K };
    }
    if huge {
        e |= bits::HUGE;
    }
    e
}

/// Encode a 4 KiB **user** leaf that is writable *and* executable: the
/// opt-in W^X compatibility hatch of PUI-42 (`UserAccess::ReadWriteExecute`
/// in an [`AddressSpace`](crate::paging::AddressSpace) that enabled it).
/// Deliberately not a [`PageFlags`]: no kernel mapping can be built RWX, and
/// this entry always carries the USER bit, so SMEP keeps Ring 0 from ever
/// executing it.
pub(crate) const fn encode_user_rwx_leaf(pa: u64) -> u64 {
    (pa & bits::ADDR) | bits::PRESENT | bits::ACCESSED | bits::WRITABLE | bits::DIRTY | bits::USER
}

/// Encode a non-leaf entry pointing at the table at `pa`. Permissions are
/// left maximal here and restricted by the leaves (x86 ANDs W, ORs NX down the walk).
pub const fn encode_table(pa: u64) -> u64 {
    (pa & bits::ADDR) | bits::PRESENT | bits::WRITABLE
}

/// Decoded leaf.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Leaf {
    /// Physical base of the page.
    pub pa: u64,
    /// Writable.
    pub writable: bool,
    /// Executable.
    pub executable: bool,
    /// Accessible from CPL 3.
    pub user: bool,
    /// Memory type (`None` if the PAT index is not one Aetherion uses).
    pub cache: Option<CacheMode>,
}

/// Decode a present leaf entry of `size`.
pub const fn decode_leaf(e: u64, size: PageSize) -> Leaf {
    let huge = !matches!(size, PageSize::Size4K);
    let pat_bit = if huge { bits::PAT_HUGE } else { bits::PAT_4K };
    let idx = ((e & bits::PWT != 0) as u8) | (((e & bits::PCD != 0) as u8) << 1) | (((e & pat_bit != 0) as u8) << 2);
    let cache = match idx {
        0 => Some(CacheMode::WriteBack),
        3 => Some(CacheMode::Uncached),
        5 => Some(CacheMode::WriteCombining),
        _ => None,
    };
    let addr_mask = if huge { bits::ADDR & !(size.bytes() - 1) } else { bits::ADDR };
    Leaf {
        pa: e & addr_mask,
        writable: e & bits::WRITABLE != 0,
        executable: e & bits::NO_EXECUTE == 0,
        user: e & bits::USER != 0,
        cache,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_user_rwx_leaf_is_user_only() {
        let e = encode_user_rwx_leaf(0x1234_5000 | 0xfff);
        assert_eq!(e & bits::ADDR, 0x1234_5000);
        assert_ne!(e & bits::USER, 0, "always USER: SMEP keeps Ring 0 off it");
        assert_ne!(e & bits::WRITABLE, 0);
        assert_eq!(e & bits::NO_EXECUTE, 0);
        assert_eq!(e & bits::HUGE, 0, "4 KiB only");
    }

    #[test]
    fn no_flags_constant_is_writable_and_executable() {
        for f in [PageFlags::READ_ONLY, PageFlags::READ_WRITE, PageFlags::READ_EXECUTE] {
            assert!(!(f.writable() && f.executable()), "{f:?} violates W^X");
            let f = f.with_cache(CacheMode::WriteCombining);
            assert!(!(f.writable() && f.executable()));
        }
    }

    #[test]
    fn leaf_bits() {
        let e = encode_leaf(0x1234_5000, PageSize::Size4K, PageFlags::READ_EXECUTE);
        assert_eq!(e & bits::ADDR, 0x1234_5000);
        assert_eq!(e & (bits::PRESENT | bits::WRITABLE | bits::USER | bits::NO_EXECUTE | bits::HUGE), bits::PRESENT);
        let e = encode_leaf(0x1234_5000, PageSize::Size4K, PageFlags::READ_WRITE);
        assert_ne!(e & bits::WRITABLE, 0);
        assert_ne!(e & bits::NO_EXECUTE, 0);
        let e = encode_leaf(0x1234_5000, PageSize::Size4K, PageFlags::READ_ONLY);
        assert_eq!(e & bits::WRITABLE, 0);
        assert_ne!(e & bits::NO_EXECUTE, 0);
    }

    #[test]
    fn huge_leaves_set_ps_and_move_pat() {
        let wc = PageFlags::READ_WRITE.with_cache(CacheMode::WriteCombining);
        let small = encode_leaf(0x8000_0000, PageSize::Size4K, wc);
        assert_ne!(small & bits::PAT_4K, 0, "4K PAT is bit 7");
        assert_eq!(small & bits::PAT_HUGE, 0);
        assert_ne!(small & bits::PWT, 0);
        assert_eq!(small & bits::PCD, 0);
        let big = encode_leaf(0x8000_0000, PageSize::Size2M, wc);
        assert_ne!(big & bits::HUGE, 0, "PS");
        assert_ne!(big & bits::PAT_HUGE, 0, "huge PAT is bit 12");
        let g = encode_leaf(0x4000_0000, PageSize::Size1G, PageFlags::READ_WRITE);
        assert_ne!(g & bits::HUGE, 0);
        assert_eq!(g & bits::PAT_HUGE, 0);
    }

    #[test]
    fn decode_roundtrips() {
        for size in PageSize::DESCENDING {
            for flags in [PageFlags::READ_ONLY, PageFlags::READ_WRITE, PageFlags::READ_EXECUTE] {
                for cache in [CacheMode::WriteBack, CacheMode::WriteCombining, CacheMode::Uncached] {
                    let f = flags.with_cache(cache);
                    let l = decode_leaf(encode_leaf(0x4000_0000, size, f), size);
                    assert_eq!(l.pa, 0x4000_0000);
                    assert_eq!((l.writable, l.executable, l.user), (f.writable(), f.executable(), false));
                    assert_eq!(l.cache, Some(cache), "{size:?} {cache:?}");
                }
            }
        }
    }

    #[test]
    fn pat_layout_matches_indices() {
        let entry = |i: u8| (PAT_VALUE >> (i * 8)) & 0xff;
        assert_eq!(entry(CacheMode::WriteBack.pat_index()), 0x06);
        assert_eq!(entry(CacheMode::WriteCombining.pat_index()), 0x01);
        assert_eq!(entry(CacheMode::Uncached.pat_index()), 0x00);
        // Unused entries stay strong-uncached.
        assert_eq!((entry(6), entry(7)), (0x00, 0x00));
    }

    #[test]
    fn table_entries_are_permissive() {
        let t = encode_table(0x5000);
        assert_eq!(t, 0x5000 | bits::PRESENT | bits::WRITABLE);
    }
}
