//! Pure paging arithmetic: page sizes, table indices, canonical addresses
//! for 4-level (48-bit) and 5-level / LA57 (57-bit) paging.
//!
//! Levels are numbered from the leaf: 1 = PT (4 KiB), 2 = PD (2 MiB),
//! 3 = PDPT (1 GiB), 4 = PML4, 5 = PML5.

/// log2 of the base page size.
pub const PAGE_SHIFT: u32 = 12;
/// Base page size.
pub const PAGE_SIZE: u64 = 1 << PAGE_SHIFT;
/// Entries per page table.
pub const TABLE_ENTRIES: usize = 512;

/// Active paging structure depth.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PagingMode {
    /// PML4 -> PDPT -> PD -> PT, 48-bit virtual addresses.
    Level4,
    /// PML5 -> PML4 -> PDPT -> PD -> PT, 57-bit virtual addresses (CR4.LA57).
    Level5,
}

impl PagingMode {
    /// Number of table levels.
    pub const fn levels(self) -> u8 {
        match self {
            Self::Level4 => 4,
            Self::Level5 => 5,
        }
    }

    /// Implemented virtual-address bits.
    pub const fn virt_bits(self) -> u32 {
        match self {
            Self::Level4 => 48,
            Self::Level5 => 57,
        }
    }

    /// Sign-extend from the top implemented bit.
    pub const fn canonicalize(self, va: u64) -> u64 {
        let shift = 64 - self.virt_bits();
        (((va << shift) as i64) >> shift) as u64
    }

    /// Whether `va` is canonical in this mode.
    pub const fn is_canonical(self, va: u64) -> bool {
        self.canonicalize(va) == va
    }

    /// First virtual address covered by top-level table slot `slot`.
    pub const fn top_slot_base(self, slot: usize) -> u64 {
        self.canonicalize((slot as u64) << level_shift(self.levels()))
    }

    /// Bytes covered by one top-level slot.
    pub const fn top_slot_size(self) -> u64 {
        1 << level_shift(self.levels())
    }

    /// Table indices for `va`, top level first (unused trailing entries are 0).
    pub const fn indices(self, va: u64) -> [usize; 5] {
        let mut out = [0; 5];
        let levels = self.levels();
        let mut i = 0;
        while i < levels as usize {
            out[i] = table_index(va, levels - i as u8);
            i += 1;
        }
        out
    }
}

/// Bit position of the index field for `level`.
pub const fn level_shift(level: u8) -> u32 {
    PAGE_SHIFT + 9 * (level as u32 - 1)
}

/// Index into the level-`level` table for `va`.
pub const fn table_index(va: u64, level: u8) -> usize {
    ((va >> level_shift(level)) & 0x1ff) as usize
}

/// Page (and physical frame) sizes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PageSize {
    /// 4 KiB (PT leaf).
    Size4K,
    /// 2 MiB (PD leaf).
    Size2M,
    /// 1 GiB (PDPT leaf; needs CPUID pdpe1gb).
    Size1G,
}

impl PageSize {
    /// Largest first.
    pub const DESCENDING: [Self; 3] = [Self::Size1G, Self::Size2M, Self::Size4K];

    /// Size in bytes.
    pub const fn bytes(self) -> u64 {
        1 << level_shift(self.leaf_level())
    }

    /// Number of 4 KiB frames.
    pub const fn frames(self) -> u64 {
        self.bytes() / PAGE_SIZE
    }

    /// Table level that holds the leaf entry.
    pub const fn leaf_level(self) -> u8 {
        match self {
            Self::Size4K => 1,
            Self::Size2M => 2,
            Self::Size1G => 3,
        }
    }

    /// Page size whose leaf lives at `level` (1..=3).
    pub const fn from_leaf_level(level: u8) -> Option<Self> {
        match level {
            1 => Some(Self::Size4K),
            2 => Some(Self::Size2M),
            3 => Some(Self::Size1G),
            _ => None,
        }
    }

    /// Whether `addr` is aligned to this size.
    pub const fn is_aligned(self, addr: u64) -> bool {
        addr & (self.bytes() - 1) == 0
    }

    /// Short label.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Size4K => "4K",
            Self::Size2M => "2M",
            Self::Size1G => "1G",
        }
    }
}

/// Round `x` down to a multiple of `align` (power of two).
pub const fn align_down(x: u64, align: u64) -> u64 {
    x & !(align - 1)
}

/// Round `x` up to a multiple of `align` (power of two); saturates.
pub const fn align_up(x: u64, align: u64) -> u64 {
    match x.checked_add(align - 1) {
        Some(v) => align_down(v, align),
        None => align_down(u64::MAX, align),
    }
}

/// Largest page size that maps `va -> pa` with both aligned and at least
/// `remaining` bytes left. `allow_1g` reflects CPUID pdpe1gb.
pub const fn best_page_size(va: u64, pa: u64, remaining: u64, allow_1g: bool) -> PageSize {
    let mut i = 0;
    while i < PageSize::DESCENDING.len() {
        let s = PageSize::DESCENDING[i];
        let usable = !matches!(s, PageSize::Size1G) || allow_1g;
        if usable && s.is_aligned(va) && s.is_aligned(pa) && remaining >= s.bytes() {
            return s;
        }
        i += 1;
    }
    PageSize::Size4K
}

#[cfg(test)]
mod tests {
    use super::*;

    const KERNEL_BASE: u64 = 0xffff_ffff_8000_0000;

    #[test]
    fn four_level_indices() {
        assert_eq!(PagingMode::Level4.indices(KERNEL_BASE)[..4], [511, 510, 0, 0]);
        let va = 0x0000_7fff_ffff_f123;
        assert_eq!(PagingMode::Level4.indices(va)[..4], [255, 511, 511, 511]);
        // HHDM base under 4-level paging is PML4 slot 256.
        assert_eq!(PagingMode::Level4.indices(0xffff_8000_0000_0000)[0], 256);
        let va = (3 << 39) | (5 << 30) | (7 << 21) | (9 << 12) | 0xabc;
        assert_eq!(PagingMode::Level4.indices(va)[..4], [3, 5, 7, 9]);
    }

    #[test]
    fn five_level_indices() {
        assert_eq!(PagingMode::Level5.indices(KERNEL_BASE), [511, 511, 510, 0, 0]);
        // Limine's 5-level HHDM base is PML5 slot 256.
        assert_eq!(PagingMode::Level5.indices(0xff00_0000_0000_0000), [256, 0, 0, 0, 0]);
        let va = (1 << 48) | (2 << 39) | (3 << 30) | (4 << 21) | (5 << 12);
        assert_eq!(PagingMode::Level5.indices(va), [1, 2, 3, 4, 5]);
    }

    #[test]
    fn canonical_addresses() {
        let m4 = PagingMode::Level4;
        let m5 = PagingMode::Level5;
        assert!(m4.is_canonical(0x0000_7fff_ffff_ffff) && m4.is_canonical(0xffff_8000_0000_0000));
        assert!(!m4.is_canonical(0x0000_8000_0000_0000) && !m4.is_canonical(0x00ff_0000_0000_0000));
        // Addresses only canonical with 57-bit virtual addressing.
        assert!(m5.is_canonical(0x00ff_ffff_ffff_ffff) && m5.is_canonical(0xff00_0000_0000_0000));
        assert!(!m5.is_canonical(0x0100_0000_0000_0000));
        assert!(m5.is_canonical(KERNEL_BASE) && m4.is_canonical(KERNEL_BASE));
    }

    #[test]
    fn top_slots() {
        assert_eq!(PagingMode::Level4.top_slot_base(256), 0xffff_8000_0000_0000);
        assert_eq!(PagingMode::Level4.top_slot_base(448), 0xffff_e000_0000_0000);
        assert_eq!(PagingMode::Level4.top_slot_size(), 512 << 30);
        assert_eq!(PagingMode::Level5.top_slot_base(256), 0xff00_0000_0000_0000);
        assert_eq!(PagingMode::Level5.top_slot_base(448), 0xffc0_0000_0000_0000);
        assert_eq!(PagingMode::Level5.top_slot_size(), 256 << 40);
    }

    #[test]
    fn page_sizes() {
        assert_eq!(PageSize::Size4K.bytes(), 4096);
        assert_eq!(PageSize::Size2M.bytes(), 2 << 20);
        assert_eq!(PageSize::Size1G.bytes(), 1 << 30);
        assert_eq!(PageSize::Size2M.frames(), 512);
        assert_eq!(PageSize::Size1G.frames(), 262_144);
        for s in PageSize::DESCENDING {
            assert_eq!(PageSize::from_leaf_level(s.leaf_level()), Some(s));
        }
        assert_eq!(align_up(0x1001, 0x1000), 0x2000);
        assert_eq!(align_down(0x1fff, 0x1000), 0x1000);
        assert_eq!(align_up(u64::MAX, 0x1000), 0xffff_ffff_ffff_f000);
    }

    #[test]
    fn best_page_size_respects_alignment_length_and_cpu() {
        let g = 1 << 30;
        let m = 2 << 20;
        assert_eq!(best_page_size(g, g, g, true), PageSize::Size1G);
        assert_eq!(best_page_size(g, g, g, false), PageSize::Size2M);
        assert_eq!(best_page_size(g, g, g - 1, true), PageSize::Size2M);
        assert_eq!(best_page_size(g + m, g + m, g, true), PageSize::Size2M);
        assert_eq!(best_page_size(g + 0x1000, g + 0x1000, g, true), PageSize::Size4K);
        // VA and PA must agree on alignment.
        assert_eq!(best_page_size(g, g + m, g, true), PageSize::Size2M);
        assert_eq!(best_page_size(g, 0x1000, g, true), PageSize::Size4K);
    }
}
