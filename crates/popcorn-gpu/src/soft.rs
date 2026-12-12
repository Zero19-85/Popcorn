//! A memory-only [`GpuDevice`] for host tests of the KMS core and of the
//! Linux personality's `/dev/dri` ABI. Buffer memory is a reference-counted
//! array of atomic words (like `frame::shm::SharedMemory`); a flush copies
//! the flushed rectangle from the backing into the resource's "host image",
//! and the screen is whatever image a scanout points at.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use crate::kms::GpuDevice;
use crate::{DeviceInfo, Display, Format, GpuError, MAX_CHUNK_PAGES, Memory, PAGE, Rect};

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

/// Test buffer memory: `pages * 512` atomic words.
#[derive(Clone, Debug)]
pub struct SoftMemory(Arc<(u64, Vec<AtomicU64>)>);

impl SoftMemory {
    /// Zeroed memory of `pages` pages.
    pub fn new(pages: usize) -> Self {
        let words = (0..pages * 512).map(|_| AtomicU64::new(0)).collect();
        Self(Arc::new((NEXT_ID.fetch_add(1, Ordering::Relaxed), words)))
    }

    /// The memory as words.
    pub fn words(&self) -> &[AtomicU64] {
        &self.0.1
    }

    /// Handles alive (clones).
    pub fn handles(&self) -> usize {
        Arc::strong_count(&self.0)
    }

    /// Read the `u32` at byte `off` (4-aligned).
    pub fn read_u32(&self, off: u64) -> Option<u32> {
        let w = self.words().get((off / 8) as usize)?.load(Ordering::Relaxed);
        Some((w >> (8 * (off % 8))) as u32)
    }

    /// Write the `u32` at byte `off` (4-aligned).
    pub fn write_u32(&self, off: u64, v: u32) -> bool {
        let Some(w) = self.words().get((off / 8) as usize) else { return false };
        let shift = 8 * (off % 8);
        let mask = 0xffff_ffffu64 << shift;
        let _ = w.try_update(Ordering::Relaxed, Ordering::Relaxed, |old| Some((old & !mask) | (u64::from(v) << shift)));
        true
    }

    /// Copy bytes at `off`.
    pub fn read_bytes(&self, off: u64, out: &mut [u8]) -> bool {
        if off.checked_add(out.len() as u64).is_none_or(|e| e > self.pages() as u64 * PAGE) {
            return false;
        }
        for (i, b) in out.iter_mut().enumerate() {
            let a = off + i as u64;
            *b = (self.words()[(a / 8) as usize].load(Ordering::Relaxed) >> (8 * (a % 8))) as u8;
        }
        true
    }

    /// Store bytes at `off`.
    pub fn write_bytes(&self, off: u64, data: &[u8]) -> bool {
        if off.checked_add(data.len() as u64).is_none_or(|e| e > self.pages() as u64 * PAGE) {
            return false;
        }
        for (i, &b) in data.iter().enumerate() {
            let a = off + i as u64;
            let shift = 8 * (a % 8);
            let _ = self.words()[(a / 8) as usize].try_update(Ordering::Relaxed, Ordering::Relaxed, |old| {
                Some((old & !(0xff << shift)) | (u64::from(b) << shift))
            });
        }
        true
    }
}

impl Memory for SoftMemory {
    fn pages(&self) -> usize {
        self.0.1.len() / 512
    }
    fn id(&self) -> u64 {
        self.0.0
    }
    fn words(&self) -> &[AtomicU64] {
        &self.0.1
    }
}

/// Write the pixel at byte `off` of a chunked buffer.
pub fn write_pixel(chunks: &[SoftMemory], off: u64, v: u32) -> bool {
    let mut off = off;
    for c in chunks {
        let len = c.pages() as u64 * PAGE;
        if off < len {
            return c.write_u32(off, v);
        }
        off -= len;
    }
    false
}

/// Read the pixel at byte `off` of a chunked buffer.
pub fn read_pixel(chunks: &[SoftMemory], off: u64) -> Option<u32> {
    let mut off = off;
    for c in chunks {
        let len = c.pages() as u64 * PAGE;
        if off < len {
            return c.read_u32(off);
        }
        off -= len;
    }
    None
}

struct SoftResource {
    width: u32,
    height: u32,
    memory: Vec<SoftMemory>,
    image: Vec<u32>,
}

/// The in-memory device.
pub struct SoftGpu {
    displays: Vec<Display>,
    resources: BTreeMap<u32, SoftResource>,
    next: u32,
    scanouts: Vec<Option<(u32, Rect)>>,
    /// Commands executed, by name (tests assert on the sequence).
    pub log: Vec<&'static str>,
    /// Fail the next `alloc` (out-of-memory tests).
    pub fail_alloc: bool,
    /// Pinned windows: address -> pages.
    windows: BTreeMap<u64, usize>,
}

impl core::fmt::Debug for SoftGpu {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "SoftGpu({} resources)", self.resources.len())
    }
}

impl SoftGpu {
    /// A device with one enabled display per `(width, height)`.
    pub fn new(displays: &[(u32, u32)]) -> Self {
        Self {
            displays: displays
                .iter()
                .enumerate()
                .map(|(i, &(width, height))| Display { scanout: i as u32, enabled: true, width, height })
                .collect(),
            resources: BTreeMap::new(),
            next: 1,
            scanouts: alloc::vec![None; displays.len()],
            log: Vec::new(),
            fail_alloc: false,
            windows: BTreeMap::new(),
        }
    }

    /// `(resource, rect)` shown on `scanout`.
    pub fn scanned_out(&self, scanout: u32) -> Option<(u32, Rect)> {
        self.scanouts.get(scanout as usize).copied().flatten()
    }

    /// Pixel `(x, y)` of what `shown` (from [`scanned_out`](Self::scanned_out))
    /// displays, as last flushed.
    pub fn screen_pixel(&self, shown: (u32, Rect), x: u32, y: u32) -> Option<u32> {
        let (res, rect) = shown;
        let r = self.resources.get(&res)?;
        if x >= rect.width || y >= rect.height {
            return None;
        }
        r.image.get(((rect.y + y) * r.width + rect.x + x) as usize).copied()
    }
}

impl GpuDevice for SoftGpu {
    type Memory = SoftMemory;

    fn info(&self) -> DeviceInfo {
        DeviceInfo {
            driver: String::from("soft_gpu"),
            description: String::from("in-memory test GPU"),
            scanouts: self.displays.len() as u32,
            max_dimension: 4096,
            render: false,
            fixed_mode: false,
        }
    }

    fn displays(&mut self) -> Result<Vec<Display>, GpuError> {
        Ok(self.displays.clone())
    }

    fn alloc(&mut self, bytes: u64) -> Result<Vec<SoftMemory>, GpuError> {
        if core::mem::take(&mut self.fail_alloc) {
            return Err(GpuError::NoMemory);
        }
        let mut pages = bytes.div_ceil(PAGE) as usize;
        let mut out = Vec::new();
        while pages > 0 {
            let n = pages.min(MAX_CHUNK_PAGES);
            out.push(SoftMemory::new(n));
            pages -= n;
        }
        Ok(out)
    }

    fn create(&mut self, width: u32, height: u32, _format: Format, memory: &[SoftMemory]) -> Result<u32, GpuError> {
        let bytes: u64 = memory.iter().map(|m| m.pages() as u64 * PAGE).sum();
        if u64::from(width) * u64::from(height) * 4 > bytes {
            return Err(GpuError::Invalid);
        }
        let id = self.next;
        self.next += 1;
        self.resources.insert(
            id,
            SoftResource { width, height, memory: memory.to_vec(), image: alloc::vec![0; (width * height) as usize] },
        );
        self.log.push("create");
        Ok(id)
    }

    fn destroy(&mut self, resource: u32) -> Result<(), GpuError> {
        if self.scanouts.iter().flatten().any(|s| s.0 == resource) {
            return Err(GpuError::Invalid);
        }
        self.resources.remove(&resource).ok_or(GpuError::NoSuchResource)?;
        self.log.push("destroy");
        Ok(())
    }

    fn scanout(&mut self, scanout: u32, target: Option<(u32, Rect)>) -> Result<(), GpuError> {
        let slot = self.scanouts.get_mut(scanout as usize).ok_or(GpuError::Invalid)?;
        if let Some((res, rect)) = target {
            let r = self.resources.get(&res).ok_or(GpuError::NoSuchResource)?;
            if !rect.fits(r.width, r.height) {
                return Err(GpuError::Invalid);
            }
        }
        *slot = target;
        self.log.push("scanout");
        Ok(())
    }

    fn flush(&mut self, resource: u32, rect: Rect, pitch: u32) -> Result<(), GpuError> {
        let r = self.resources.get_mut(&resource).ok_or(GpuError::NoSuchResource)?;
        let rect = rect.clamp(r.width, r.height);
        for y in rect.y..rect.y + rect.height {
            for x in rect.x..rect.x + rect.width {
                let px =
                    read_pixel(&r.memory, u64::from(y) * u64::from(pitch) + u64::from(x) * 4).ok_or(GpuError::Dma)?;
                r.image[(y * r.width + x) as usize] = px;
            }
        }
        self.log.push("flush");
        Ok(())
    }

    fn resources(&self) -> usize {
        self.resources.len()
    }

    fn map_window(&mut self, memory: &SoftMemory) -> Result<u64, GpuError> {
        let at = 0x8000_0000 + self.windows.keys().last().map_or(0, |&w| w - 0x8000_0000 + (1 << 21));
        self.windows.insert(at, memory.pages());
        Ok(at)
    }

    fn unmap_window(&mut self, window: u64, pages: usize) -> Result<(), GpuError> {
        match self.windows.get(&window) {
            Some(&p) if p == pages => {
                self.windows.remove(&window);
                Ok(())
            }
            _ => Err(GpuError::Invalid),
        }
    }

    fn window_pages(&self) -> usize {
        self.windows.values().sum()
    }
}
