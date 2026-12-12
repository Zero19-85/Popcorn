//! Safe handle to the GOP linear framebuffer.
//!
//! Pixels are exposed as `&'static [AtomicU32]`. A relaxed atomic store of a
//! `u32` compiles to a plain `mov`, but unlike raw volatile writes it is
//! data-race-free by construction, so the handle is `Copy + Send + Sync` and
//! any number of lock-free writers can draw concurrently without `unsafe`.

use core::fmt;
use core::sync::atomic::{AtomicU32, Ordering};

/// Bit layout of a 32-bit pixel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(missing_docs)]
pub struct PixelFormat {
    pub red_size: u8,
    pub red_shift: u8,
    pub green_size: u8,
    pub green_shift: u8,
    pub blue_size: u8,
    pub blue_shift: u8,
}

impl PixelFormat {
    /// Every channel is 1..=8 bits wide, fits inside 32 bits and no two
    /// channels overlap.
    pub fn is_valid(&self) -> bool {
        let ok = |size: u8, shift: u8| (1..=8).contains(&size) && u32::from(size) + u32::from(shift) <= 32;
        let mask = |size: u8, shift: u8| ((1u64 << size) - 1) << shift;
        if !(ok(self.red_size, self.red_shift)
            && ok(self.green_size, self.green_shift)
            && ok(self.blue_size, self.blue_shift))
        {
            return false;
        }
        let (r, g, b) = (
            mask(self.red_size, self.red_shift),
            mask(self.green_size, self.green_shift),
            mask(self.blue_size, self.blue_shift),
        );
        r & g == 0 && r & b == 0 && g & b == 0
    }

    /// UEFI `PixelBlueGreenRedReserved8BitPerColor`: bytes B, G, R, X in memory.
    pub const BGRX: Self =
        Self { red_size: 8, red_shift: 16, green_size: 8, green_shift: 8, blue_size: 8, blue_shift: 0 };
    /// UEFI `PixelRedGreenBlueReserved8BitPerColor`: bytes R, G, B, X in memory.
    pub const RGBX: Self =
        Self { red_size: 8, red_shift: 0, green_size: 8, green_shift: 8, blue_size: 8, blue_shift: 16 };
}

/// An 8-bit-per-channel colour.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(missing_docs)]
pub struct Rgb {
    pub r: u8,
    pub g: u8,
    pub b: u8,
}

impl Rgb {
    /// Build from `0xRRGGBB`.
    pub const fn hex(rgb: u32) -> Self {
        Self { r: (rgb >> 16) as u8, g: (rgb >> 8) as u8, b: rgb as u8 }
    }
}

/// The linear framebuffer: `height` rows of `stride` pixels, `width` visible.
#[derive(Clone, Copy)]
pub struct Framebuffer {
    pixels: &'static [AtomicU32],
    width: usize,
    height: usize,
    stride: usize,
    format: PixelFormat,
}

impl Framebuffer {
    /// # Safety
    ///
    /// `base` must be non-null, 4-byte aligned, and point to `stride * height`
    /// writable `u32` pixels that remain mapped for `'static`, and that memory
    /// must never be accessed through non-atomic Rust references. `width <=
    /// stride` and `stride * height` must not overflow.
    pub(crate) unsafe fn from_raw(
        base: *mut u32,
        width: usize,
        height: usize,
        stride: usize,
        format: PixelFormat,
    ) -> Self {
        // SAFETY: guaranteed by the caller; `AtomicU32` has the same size and
        // alignment as `u32`, and atomics may alias other atomic accesses.
        let pixels = unsafe { core::slice::from_raw_parts(base.cast::<AtomicU32>(), stride * height) };
        Self { pixels, width, height, stride, format }
    }

    /// A framebuffer over `pixels` (row `y` starts at `y * stride`; only the
    /// first `width` pixels of a row are visible). Safe: the memory is a
    /// `'static` slice of atomics. `None` unless `0 < width <= stride`,
    /// `height > 0`, `stride * height` pixels exist and `format` is valid.
    /// Used for off-screen surfaces and host tests of the console.
    pub fn from_static(
        pixels: &'static [AtomicU32],
        width: usize,
        height: usize,
        stride: usize,
        format: PixelFormat,
    ) -> Option<Self> {
        if width == 0 || height == 0 || width > stride || !format.is_valid() {
            return None;
        }
        let pixels = pixels.get(..stride.checked_mul(height)?)?;
        Some(Self { pixels, width, height, stride, format })
    }

    /// Visible width in pixels.
    pub fn width(&self) -> usize {
        self.width
    }

    /// Height in pixels.
    pub fn height(&self) -> usize {
        self.height
    }

    /// Pixels from the start of one row to the next (`>= width`; firmware
    /// often pads rows, e.g. a 1366-pixel mode with a 1376-pixel pitch).
    pub fn stride(&self) -> usize {
        self.stride
    }

    /// `(virtual base, byte length)` of the pixel memory.
    pub(crate) fn mapping(&self) -> (u64, u64) {
        (self.pixels.as_ptr() as u64, (self.pixels.len() * 4) as u64)
    }

    /// Pixel bit layout.
    pub fn format(&self) -> PixelFormat {
        self.format
    }

    /// Encode a colour into this framebuffer's native pixel value.
    #[inline]
    pub fn encode(&self, c: Rgb) -> u32 {
        let f = &self.format;
        let ch = |v: u8, size: u8, shift: u8| (u32::from(v) >> (8 - size)) << shift;
        ch(c.r, f.red_size, f.red_shift) | ch(c.g, f.green_size, f.green_shift) | ch(c.b, f.blue_size, f.blue_shift)
    }

    /// The visible pixels of row `y` (`width` entries), or `None` if out of range.
    #[inline]
    pub fn row(&self, y: usize) -> Option<&'static [AtomicU32]> {
        if y >= self.height {
            return None;
        }
        let start = y * self.stride;
        self.pixels.get(start..start + self.width)
    }

    /// Write one pre-encoded pixel; out-of-bounds writes are ignored.
    #[inline]
    pub fn write_raw(&self, x: usize, y: usize, px: u32) {
        if x < self.width
            && let Some(row) = self.row(y)
        {
            row[x].store(px, Ordering::Relaxed);
        }
    }

    /// Write one pixel; out-of-bounds writes are ignored.
    #[inline]
    pub fn put_pixel(&self, x: usize, y: usize, c: Rgb) {
        self.write_raw(x, y, self.encode(c));
    }

    /// Fill a rectangle, clipped to the screen.
    pub fn fill_rect(&self, x: usize, y: usize, w: usize, h: usize, c: Rgb) {
        let px = self.encode(c);
        let x_end = x.saturating_add(w).min(self.width);
        let y_end = y.saturating_add(h).min(self.height);
        for yy in y..y_end {
            if let Some(row) = self.row(yy) {
                for p in row.get(x..x_end).unwrap_or(&[]) {
                    p.store(px, Ordering::Relaxed);
                }
            }
        }
    }

    /// Fill the whole visible area.
    pub fn clear(&self, c: Rgb) {
        self.fill_rect(0, 0, self.width, self.height, c);
    }
}

impl fmt::Debug for Framebuffer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Framebuffer")
            .field("width", &self.width)
            .field("height", &self.height)
            .field("stride", &self.stride)
            .field("format", &self.format)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn surface(len: usize) -> &'static [AtomicU32] {
        Vec::leak((0..len).map(|_| AtomicU32::new(0)).collect())
    }

    #[test]
    fn pixel_formats() {
        assert!(PixelFormat::BGRX.is_valid() && PixelFormat::RGBX.is_valid());
        let fb = Framebuffer::from_static(surface(4), 2, 2, 2, PixelFormat::BGRX).unwrap();
        assert_eq!(fb.encode(Rgb::hex(0x11_2233)), 0x0011_2233);
        let fb = Framebuffer::from_static(surface(4), 2, 2, 2, PixelFormat::RGBX).unwrap();
        assert_eq!(fb.encode(Rgb::hex(0x11_2233)), 0x0033_2211);
        // 5:6:5-style narrow channels keep the high bits.
        let f565 =
            PixelFormat { red_size: 5, red_shift: 11, green_size: 6, green_shift: 5, blue_size: 5, blue_shift: 0 };
        let fb = Framebuffer::from_static(surface(1), 1, 1, 1, f565).unwrap();
        assert_eq!(fb.encode(Rgb::hex(0xff_ffff)), 0xffff);
        // Overlapping, empty, too wide or out-of-range channels are refused.
        let overlap = PixelFormat { green_shift: 12, ..PixelFormat::BGRX };
        let empty = PixelFormat { blue_size: 0, ..PixelFormat::BGRX };
        let wide = PixelFormat { red_size: 9, ..PixelFormat::BGRX };
        let high = PixelFormat { red_shift: 25, ..PixelFormat::BGRX };
        for bad in [overlap, empty, wide, high] {
            assert!(!bad.is_valid(), "{bad:?}");
            assert!(Framebuffer::from_static(surface(4), 2, 2, 2, bad).is_none());
        }
    }

    #[test]
    fn padded_rows_and_bounds() {
        // 3 visible pixels, 5-pixel pitch, 2 rows: padding is never written.
        let px = surface(10);
        let fb = Framebuffer::from_static(px, 3, 2, 5, PixelFormat::BGRX).unwrap();
        assert_eq!((fb.width(), fb.height(), fb.stride()), (3, 2, 5));
        fb.clear(Rgb::hex(0xff_ffff));
        fb.put_pixel(99, 0, Rgb::hex(0x12_3456)); // ignored
        fb.put_pixel(0, 99, Rgb::hex(0x12_3456)); // ignored
        fb.fill_rect(2, 1, usize::MAX, usize::MAX, Rgb::hex(0x01_0203)); // clipped
        let v: Vec<u32> = px.iter().map(|p| p.load(Ordering::Relaxed)).collect();
        assert_eq!(v, [0xffffff, 0xffffff, 0xffffff, 0, 0, 0xffffff, 0xffffff, 0x010203, 0, 0]);
        assert_eq!(fb.row(1).map(<[_]>::len), Some(3));
        assert!(fb.row(2).is_none());
        // Geometry the memory cannot hold is refused.
        assert!(Framebuffer::from_static(surface(9), 3, 2, 5, PixelFormat::BGRX).is_none());
        assert!(Framebuffer::from_static(surface(10), 6, 2, 5, PixelFormat::BGRX).is_none());
        assert!(Framebuffer::from_static(surface(10), 0, 2, 5, PixelFormat::BGRX).is_none());
        assert!(Framebuffer::from_static(surface(10), 1, usize::MAX, usize::MAX, PixelFormat::BGRX).is_none());
    }
}
