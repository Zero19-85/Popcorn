//! A `simpledrm`-style [`GpuDevice`] over the firmware's linear
//! framebuffer (UEFI GOP): what `/dev/dri/card0` drives when the machine has
//! no VirtIO-GPU (bare metal, or a GPU Aetherion has no driver for).
//!
//! * One display, one **fixed mode**: the framebuffer's own resolution
//!   ([`DeviceInfo::fixed_mode`]); a mode set must cover exactly that.
//! * Dumb buffers are ordinary shared memory (rw- NX in user space, as on
//!   every device); a flush **blits** the flushed rectangle of the buffer
//!   that is scanned out (XRGB8888 / ARGB8888, any pitch) onto the
//!   framebuffer, converting to its pixel format and stride. Buffers that
//!   are not on screen flush nothing.
//! * While a scanout is on, `active` is set: the kernel console stops
//!   drawing on the framebuffer (it would scribble over the compositor),
//!   and draws again once the last client turned the scanout off. The
//!   kernel's GPU wrapper does the handoff around [`GopGpu::scanout`]
//!   (waits for a console draw in progress; repaints the console after).
//!
//! The framebuffer is the frame's safe [`Framebuffer`] (atomic pixels);
//! nothing here needs `unsafe`. Host-tested over a framebuffer in memory.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};

use seraph_frame::framebuffer::{Framebuffer, Rgb};

use crate::kms::GpuDevice;
use crate::{DeviceInfo, Display, Format, GpuError, MAX_CHUNK_PAGES, Memory, PAGE, Rect};

/// Buffer memory for a [`GopGpu`].
pub trait GopMemory {
    /// The memory type.
    type Memory: Memory;
    /// Fresh zeroed memory of `pages` pages (1..=[`MAX_CHUNK_PAGES`]).
    fn alloc(&mut self, pages: usize) -> Option<Self::Memory>;
}

struct Resource<M> {
    width: u32,
    height: u32,
    memory: Vec<M>,
}

/// The firmware framebuffer as a one-scanout GPU.
pub struct GopGpu<A: GopMemory> {
    fb: Framebuffer,
    mem: A,
    resources: BTreeMap<u32, Resource<A::Memory>>,
    next: u32,
    shown: Option<(u32, Rect)>,
    active: Option<&'static AtomicBool>,
    /// Pixels blitted (statistics).
    pub blitted: u64,
}

impl<A: GopMemory> core::fmt::Debug for GopGpu<A> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "GopGpu({}x{}, {} resources)", self.fb.width(), self.fb.height(), self.resources.len())
    }
}

impl<A: GopMemory> GopGpu<A> {
    /// Drive `fb`, allocating buffers from `mem`; `active` is set while a
    /// scanout is on.
    pub fn new(fb: Framebuffer, mem: A, active: Option<&'static AtomicBool>) -> Self {
        Self { fb, mem, resources: BTreeMap::new(), next: 1, shown: None, active, blitted: 0 }
    }

    /// The framebuffer's size.
    pub fn size(&self) -> (u32, u32) {
        (self.fb.width() as u32, self.fb.height() as u32)
    }

    /// The resource and rectangle on screen.
    pub fn shown(&self) -> Option<(u32, Rect)> {
        self.shown
    }

    /// Read the 32-bit pixel at byte `off` of `memory` (chunks back to back).
    fn pixel(memory: &[A::Memory], off: u64) -> u32 {
        let mut off = off;
        for c in memory {
            let len = c.pages() as u64 * PAGE;
            if off < len {
                let w = c.words().get((off / 8) as usize).map_or(0, |w| w.load(Ordering::Relaxed));
                return (w >> (8 * (off % 8))) as u32;
            }
            off -= len;
        }
        0
    }
}

impl<A: GopMemory> GpuDevice for GopGpu<A> {
    type Memory = A::Memory;

    fn info(&self) -> DeviceInfo {
        DeviceInfo {
            driver: String::from("simpledrm"),
            description: String::from("Aetherion firmware framebuffer (GOP)"),
            scanouts: 1,
            max_dimension: (self.fb.width().max(self.fb.height()) as u32).max(1),
            render: false,
            fixed_mode: true,
        }
    }

    fn displays(&mut self) -> Result<Vec<Display>, GpuError> {
        let (width, height) = self.size();
        Ok(alloc::vec![Display { scanout: 0, enabled: true, width, height }])
    }

    fn alloc(&mut self, bytes: u64) -> Result<Vec<A::Memory>, GpuError> {
        let mut pages = bytes.div_ceil(PAGE) as usize;
        let mut out = Vec::new();
        while pages > 0 {
            let n = pages.min(MAX_CHUNK_PAGES);
            out.push(self.mem.alloc(n).ok_or(GpuError::NoMemory)?);
            pages -= n;
        }
        Ok(out)
    }

    fn create(&mut self, width: u32, height: u32, _format: Format, memory: &[A::Memory]) -> Result<u32, GpuError> {
        let bytes: u64 = memory.iter().map(|m| m.pages() as u64 * PAGE).sum();
        if width == 0 || height == 0 || u64::from(width) * u64::from(height) * 4 > bytes {
            return Err(GpuError::Invalid);
        }
        let id = self.next;
        self.next += 1;
        self.resources.insert(id, Resource { width, height, memory: memory.to_vec() });
        Ok(id)
    }

    fn destroy(&mut self, resource: u32) -> Result<(), GpuError> {
        if self.shown.is_some_and(|s| s.0 == resource) {
            return Err(GpuError::Invalid);
        }
        self.resources.remove(&resource).map(|_| ()).ok_or(GpuError::NoSuchResource)
    }

    fn scanout(&mut self, scanout: u32, target: Option<(u32, Rect)>) -> Result<(), GpuError> {
        if scanout != 0 {
            return Err(GpuError::Invalid);
        }
        if let Some((res, rect)) = target {
            let r = self.resources.get(&res).ok_or(GpuError::NoSuchResource)?;
            let (w, h) = self.size();
            // The one mode: the framebuffer's own size.
            if rect.width != w || rect.height != h || !rect.fits(r.width, r.height) {
                return Err(GpuError::Invalid);
            }
        }
        self.shown = target;
        if let Some(a) = self.active {
            a.store(target.is_some(), Ordering::Release);
        }
        Ok(())
    }

    fn flush(&mut self, resource: u32, rect: Rect, pitch: u32) -> Result<(), GpuError> {
        let r = self.resources.get(&resource).ok_or(GpuError::NoSuchResource)?;
        let Some((shown, view)) = self.shown else { return Ok(()) };
        if shown != resource {
            return Ok(());
        }
        // The flushed part of the visible window, in buffer coordinates.
        let rect = rect.clamp(r.width, r.height);
        let x0 = rect.x.max(view.x);
        let y0 = rect.y.max(view.y);
        let x1 = (rect.x + rect.width).min(view.x + view.width);
        let y1 = (rect.y + rect.height).min(view.y + view.height);
        for y in y0..y1 {
            let row = u64::from(y) * u64::from(pitch);
            for x in x0..x1 {
                let px = Self::pixel(&r.memory, row + u64::from(x) * 4);
                let c = Rgb::hex(px & 0x00ff_ffff);
                self.fb.put_pixel((x - view.x) as usize, (y - view.y) as usize, c);
            }
        }
        self.blitted += u64::from(x1.saturating_sub(x0)) * u64::from(y1.saturating_sub(y0));
        Ok(())
    }

    fn resources(&self) -> usize {
        self.resources.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kms::{FbRequest, Kms, ModeInfo, Node};
    use crate::soft::{SoftMemory, write_pixel};
    use cherub_cap::Rights;
    use core::sync::atomic::AtomicU32;
    use seraph_frame::framebuffer::PixelFormat;

    struct Soft;
    impl GopMemory for Soft {
        type Memory = SoftMemory;
        fn alloc(&mut self, pages: usize) -> Option<SoftMemory> {
            Some(SoftMemory::new(pages))
        }
    }

    fn fb(w: usize, h: usize, stride: usize, format: PixelFormat) -> (Framebuffer, &'static [AtomicU32]) {
        let px: &'static [AtomicU32] = Vec::leak((0..stride * h).map(|_| AtomicU32::new(0)).collect());
        (Framebuffer::from_static(px, w, h, stride, format).expect("fb"), px)
    }

    #[test]
    fn one_fixed_mode_and_blits_in_the_framebuffer_format() {
        let active: &'static AtomicBool = Box::leak(Box::new(AtomicBool::new(false)));
        let (fbuf, px) = fb(64, 48, 80, PixelFormat::RGBX);
        let mut k = Kms::new(GopGpu::new(fbuf, Soft, Some(active))).expect("kms");
        assert!(k.info().fixed_mode);
        let c = k.open(Node::Primary, Rights::READ | Rights::WRITE).expect("open");
        let conn = k.connector(c, crate::kms::CONNECTOR_BASE).expect("connector");
        assert_eq!(conn.modes.len(), 1, "only the native mode");
        assert_eq!((conn.modes[0].hdisplay, conn.modes[0].vdisplay), (64, 48));
        let d = k.create_dumb(c, 64, 48, 32).expect("dumb");
        let fbid = k
            .add_fb(
                c,
                FbRequest {
                    width: 64,
                    height: 48,
                    pitch: d.pitch,
                    format: Format::Xrgb8888,
                    handle: d.handle,
                    offset: 0,
                },
            )
            .expect("fb");
        // A mode other than the native one is refused.
        let crtc = crate::kms::CRTC_BASE;
        let bad = ModeInfo::new(32, 24, false);
        assert!(k.set_crtc(c, crtc, Some(fbid), (0, 0), &[crate::kms::CONNECTOR_BASE], Some(bad)).is_err());
        k.set_crtc(c, crtc, Some(fbid), (0, 0), &[crate::kms::CONNECTOR_BASE], Some(conn.modes[0])).expect("mode set");
        assert!(active.load(Ordering::Acquire), "the console steps aside");
        let mem = k.mmap(c, k.map_dumb(c, d.handle).expect("map"), u64::from(d.pitch) * 48).expect("mmap");
        // Red at (3, 2), XRGB8888 0x00ff0000.
        assert!(write_pixel(&mem, 2 * u64::from(d.pitch) + 3 * 4, 0x00ff_0000));
        k.dirty_fb(c, fbid, &[]).expect("flush");
        // RGBX: red in the low byte; stride 80.
        assert_eq!(px[2 * 80 + 3].load(Ordering::Relaxed), 0x0000_00ff);
        // A page flip to a second buffer shows it and reports 60 Hz.
        let d2 = k.create_dumb(c, 64, 48, 32).expect("dumb2");
        let fb2 = k
            .add_fb(
                c,
                FbRequest {
                    width: 64,
                    height: 48,
                    pitch: d2.pitch,
                    format: Format::Xrgb8888,
                    handle: d2.handle,
                    offset: 0,
                },
            )
            .expect("fb2");
        let mem2 = k.mmap(c, k.map_dumb(c, d2.handle).expect("map"), u64::from(d2.pitch) * 48).expect("mmap");
        assert!(write_pixel(&mem2, 0, 0x0000_ff00));
        assert_eq!(k.page_flip(c, crtc, fb2).expect("flip"), 60);
        assert_eq!(px[0].load(Ordering::Relaxed), 0x0000_ff00, "green moved in");
        assert_eq!(k.vblank_hz(c, 0).expect("vblank"), 60);
        assert_eq!(k.stats().flips, 1);
        k.set_crtc(c, crtc, None, (0, 0), &[], None).expect("off");
        assert!(!active.load(Ordering::Acquire), "the console comes back");
        assert!(k.vblank_hz(c, 0).is_err(), "no vblanks while off");
        k.close(c);
        assert_eq!(k.device().resources(), 0);
    }
}
