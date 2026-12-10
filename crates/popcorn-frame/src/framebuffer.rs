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
    /// Every channel is 1..=8 bits wide and fits inside 32 bits.
    pub fn is_valid(&self) -> bool {
        let ok = |size: u8, shift: u8| (1..=8).contains(&size) && u32::from(size) + u32::from(shift) <= 32;
        ok(self.red_size, self.red_shift)
            && ok(self.green_size, self.green_shift)
            && ok(self.blue_size, self.blue_shift)
    }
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

    /// Visible width in pixels.
    pub fn width(&self) -> usize {
        self.width
    }

    /// Height in pixels.
    pub fn height(&self) -> usize {
        self.height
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
