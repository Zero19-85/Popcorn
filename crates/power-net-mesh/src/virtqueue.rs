//! Split virtqueues (VirtIO 1.x §2.7) in one device-visible page.
//!
//! Layout of the page (queue size `n`, at most [`MAX_QUEUE_SIZE`]):
//!
//! ```text
//! 0                 descriptor table   n x 16 bytes {addr u64, len u32, flags u16, next u16}
//! 16n               available ring     flags u16, idx u16, ring[n] u16, used_event u16
//! align4(18n + 6)   used ring          flags u16, idx u16, ring[n] {id u32, len u32}, avail_event u16
//! ```
//!
//! The driver keeps its own record of every chain it handed out, so a device
//! answering with a bogus or repeated head (or overwriting the descriptor
//! table) cannot make it free or reuse descriptors it should not: such a
//! completion is reported as [`NetError::BadResponse`] and ignored.

use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{Ordering, fence};

use crate::{Dma, NetError};

/// Largest queue the driver sets up (the rings then still fit one page).
pub const MAX_QUEUE_SIZE: u16 = 128;

/// `VIRTQ_DESC_F_NEXT`.
pub const DESC_NEXT: u16 = 1;
/// `VIRTQ_DESC_F_WRITE` (device writes this buffer).
pub const DESC_WRITE: u16 = 2;

/// One buffer of a chain: device address, length, and whether the device
/// writes it (otherwise it reads it).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Buffer {
    /// IOVA.
    pub addr: u64,
    /// Bytes.
    pub len: u32,
    /// Device-writable.
    pub write: bool,
}

/// A completed chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Used {
    /// Head descriptor of the chain.
    pub head: u16,
    /// Bytes the device wrote into the chain's writable buffers.
    pub len: u32,
}

/// A split virtqueue owned by the driver.
#[derive(Debug)]
pub struct SplitQueue {
    index: u16,
    size: u16,
    page: u64,
    free: Vec<u16>,
    /// Descriptors of each in-flight chain, by head.
    chains: Vec<Option<Vec<u16>>>,
    avail_idx: u16,
    last_used: u16,
    notify_off: u16,
}

/// Byte offset of the available ring.
pub const fn avail_offset(size: u16) -> u64 {
    16 * size as u64
}

/// Byte offset of the used ring.
pub const fn used_offset(size: u16) -> u64 {
    (avail_offset(size) + 6 + 2 * size as u64).next_multiple_of(4)
}

impl SplitQueue {
    /// A queue of `size` entries (a power of two, 1..=[`MAX_QUEUE_SIZE`])
    /// in a fresh zeroed page.
    pub fn new(dma: &mut impl Dma, index: u16, size: u16) -> Result<Self, NetError> {
        if size == 0 || size > MAX_QUEUE_SIZE || !size.is_power_of_two() {
            return Err(NetError::Invalid);
        }
        let page = dma.alloc_page().ok_or(NetError::Dma)?;
        Ok(Self {
            index,
            size,
            page,
            free: (0..size).rev().collect(),
            chains: vec![None; usize::from(size)],
            avail_idx: 0,
            last_used: 0,
            notify_off: 0,
        })
    }

    /// Queue index (0: receiveq, 1: transmitq for VirtIO-Net).
    pub fn index(&self) -> u16 {
        self.index
    }

    /// Entries.
    pub fn size(&self) -> u16 {
        self.size
    }

    /// Device address of the descriptor table.
    pub fn desc_addr(&self) -> u64 {
        self.page
    }

    /// Device address of the available ring.
    pub fn avail_addr(&self) -> u64 {
        self.page + avail_offset(self.size)
    }

    /// Device address of the used ring.
    pub fn used_addr(&self) -> u64 {
        self.page + used_offset(self.size)
    }

    /// `queue_notify_off` the device reported.
    pub fn notify_off(&self) -> u16 {
        self.notify_off
    }

    /// Record `queue_notify_off`.
    pub fn set_notify_off(&mut self, off: u16) {
        self.notify_off = off;
    }

    /// Free descriptors.
    pub fn free_descriptors(&self) -> usize {
        self.free.len()
    }

    /// Chains the device has not completed yet.
    pub fn in_flight(&self) -> usize {
        self.chains.iter().filter(|c| c.is_some()).count()
    }

    /// Publish a chain of `bufs` (device-readable ones first, as the spec
    /// requires) and return its head. The caller then notifies the device.
    pub fn push(&mut self, dma: &mut impl Dma, bufs: &[Buffer]) -> Result<u16, NetError> {
        if bufs.is_empty() || bufs.windows(2).any(|w| w[0].write && !w[1].write) {
            return Err(NetError::Invalid);
        }
        if bufs.len() > self.free.len() {
            return Err(NetError::QueueFull);
        }
        let ids: Vec<u16> = (0..bufs.len()).filter_map(|_| self.free.pop()).collect();
        for (i, (b, &id)) in bufs.iter().zip(&ids).enumerate() {
            let next = ids.get(i + 1).copied();
            let flags = if b.write { DESC_WRITE } else { 0 } | if next.is_some() { DESC_NEXT } else { 0 };
            let o = 16 * u64::from(id);
            let ok = dma.write_u64(self.page, o, b.addr)
                && dma.write_u32(self.page, o + 8, b.len)
                && dma.write_u16(self.page, o + 12, flags)
                && dma.write_u16(self.page, o + 14, next.unwrap_or(0));
            if !ok {
                self.free.extend(ids.iter().rev());
                return Err(NetError::Dma);
            }
        }
        let head = ids[0];
        let slot = u64::from(self.avail_idx % self.size);
        if !dma.write_u16(self.page, avail_offset(self.size) + 4 + 2 * slot, head) {
            self.free.extend(ids.iter().rev());
            return Err(NetError::Dma);
        }
        self.chains[usize::from(head)] = Some(ids);
        // Descriptors and ring entry before the index the device polls.
        fence(Ordering::Release);
        self.avail_idx = self.avail_idx.wrapping_add(1);
        if !dma.write_u16(self.page, avail_offset(self.size) + 2, self.avail_idx) {
            return Err(NetError::Dma);
        }
        fence(Ordering::SeqCst);
        Ok(head)
    }

    /// Whether the device has published a completion not yet popped.
    pub fn has_used(&self, dma: &impl Dma) -> bool {
        dma.read_u16(self.page, used_offset(self.size) + 2).is_some_and(|idx| idx != self.last_used)
    }

    /// Take the next completion, freeing its chain. `None` if there is
    /// none; `Some(Err(BadResponse))` if the device named a head that is
    /// not in flight (the entry is skipped).
    pub fn pop_used(&mut self, dma: &impl Dma) -> Option<Result<Used, NetError>> {
        let used = used_offset(self.size);
        let idx = dma.read_u16(self.page, used + 2)?;
        if idx == self.last_used {
            return None;
        }
        // The index before the entry it covers.
        fence(Ordering::Acquire);
        let slot = u64::from(self.last_used % self.size);
        self.last_used = self.last_used.wrapping_add(1);
        let (Some(id), Some(len)) =
            (dma.read_u32(self.page, used + 4 + 8 * slot), dma.read_u32(self.page, used + 8 + 8 * slot))
        else {
            return Some(Err(NetError::Dma));
        };
        let Some(chain) = usize::try_from(id).ok().and_then(|i| self.chains.get_mut(i)).and_then(Option::take) else {
            return Some(Err(NetError::BadResponse));
        };
        self.free.extend(chain.iter().rev());
        Some(Ok(Used { head: id as u16, len }))
    }

    /// Give the ring page back (the device must be reset first).
    pub fn release(self, dma: &mut impl Dma) {
        dma.free_page(self.page);
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::sim::SimDma;

    /// Play the device: complete the chain in available slot `slot` with `len`.
    pub(crate) fn device_complete(dma: &mut SimDma, q: &SplitQueue, avail_slot: u16, len: u32) {
        let head = dma.read_u16(q.page, avail_offset(q.size) + 4 + 2 * u64::from(avail_slot % q.size)).unwrap();
        let used = used_offset(q.size);
        let idx = dma.read_u16(q.page, used + 2).unwrap();
        let s = u64::from(idx % q.size);
        assert!(dma.write_u32(q.page, used + 4 + 8 * s, u32::from(head)));
        assert!(dma.write_u32(q.page, used + 8 + 8 * s, len));
        assert!(dma.write_u16(q.page, used + 2, idx.wrapping_add(1)));
    }

    #[test]
    fn rings_fit_one_page() {
        for size in [1u16, 2, 16, 64, MAX_QUEUE_SIZE] {
            assert!(used_offset(size) + 6 + 8 * u64::from(size) <= 4096, "size {size}");
            assert_eq!(used_offset(size) % 4, 0);
        }
        assert_eq!(avail_offset(64), 1024);
        assert_eq!(used_offset(64), 1160);
    }

    #[test]
    fn chains_are_linked_and_published() {
        let mut dma = SimDma::default();
        let mut q = SplitQueue::new(&mut dma, 0, 8).unwrap();
        assert!(SplitQueue::new(&mut dma, 0, 6).is_err(), "not a power of two");
        let bufs =
            [Buffer { addr: 0x10_0000, len: 40, write: false }, Buffer { addr: 0x20_0000, len: 24, write: true }];
        let head = q.push(&mut dma, &bufs).unwrap();
        assert_eq!(q.free_descriptors(), 6);
        // Descriptor contents.
        let d = |i: u16, o: u64| dma.read_u32(q.page, 16 * u64::from(i) + o).unwrap();
        assert_eq!((d(head, 0), d(head, 8)), (0x10_0000, 40));
        let flags = dma.read_u16(q.page, 16 * u64::from(head) + 12).unwrap();
        let next = dma.read_u16(q.page, 16 * u64::from(head) + 14).unwrap();
        assert_eq!(flags, DESC_NEXT);
        assert_eq!(dma.read_u16(q.page, 16 * u64::from(next) + 12).unwrap(), DESC_WRITE);
        assert_eq!(d(next, 0), 0x20_0000);
        // Available ring.
        assert_eq!(dma.read_u16(q.page, avail_offset(8) + 2), Some(1));
        assert_eq!(dma.read_u16(q.page, avail_offset(8) + 4), Some(head));
        // Writable buffers must come last.
        assert_eq!(q.push(&mut dma, &[bufs[1], bufs[0]]), Err(NetError::Invalid));
        assert!(!q.has_used(&dma));
        device_complete(&mut dma, &q, 0, 24);
        assert!(q.has_used(&dma));
        assert_eq!(q.pop_used(&dma), Some(Ok(Used { head, len: 24 })));
        assert_eq!(q.pop_used(&dma), None);
        assert_eq!(q.free_descriptors(), 8);
        q.release(&mut dma);
        assert_eq!(dma.pages(), 0);
    }

    #[test]
    fn indices_wrap_and_the_queue_fills_up() {
        let mut dma = SimDma::default();
        let mut q = SplitQueue::new(&mut dma, 0, 4).unwrap();
        let one = [Buffer { addr: 0x1000, len: 8, write: false }];
        // Far more round trips than 2^16 / size to wrap the free-running indices.
        for n in 0..70_000u32 {
            let h = q.push(&mut dma, &one).unwrap();
            device_complete(&mut dma, &q, n as u16, 0);
            assert_eq!(q.pop_used(&dma), Some(Ok(Used { head: h, len: 0 })));
        }
        assert_eq!(q.avail_idx, 70_000u32 as u16);
        for _ in 0..4 {
            q.push(&mut dma, &one).unwrap();
        }
        assert_eq!(q.push(&mut dma, &one), Err(NetError::QueueFull));
        assert_eq!(q.in_flight(), 4);
    }

    #[test]
    fn bogus_completions_free_nothing() {
        let mut dma = SimDma::default();
        let mut q = SplitQueue::new(&mut dma, 0, 4).unwrap();
        let h = q.push(&mut dma, &[Buffer { addr: 0x1000, len: 8, write: false }]).unwrap();
        // The device names a descriptor that is not a head in flight.
        let used = used_offset(4);
        assert!(dma.write_u32(q.page, used + 4, 3));
        assert!(dma.write_u16(q.page, used + 2, 1));
        assert_eq!(q.pop_used(&dma), Some(Err(NetError::BadResponse)));
        assert_eq!(q.free_descriptors(), 3, "nothing freed");
        // An out-of-range id.
        assert!(dma.write_u32(q.page, used + 12, 0xffff_ffff));
        assert!(dma.write_u16(q.page, used + 2, 2));
        assert_eq!(q.pop_used(&dma), Some(Err(NetError::BadResponse)));
        // The real completion still works, but only once.
        assert!(dma.write_u32(q.page, used + 20, u32::from(h)));
        assert!(dma.write_u32(q.page, used + 28, u32::from(h)));
        assert!(dma.write_u16(q.page, used + 2, 4));
        assert_eq!(q.pop_used(&dma), Some(Ok(Used { head: h, len: 0 })));
        assert_eq!(q.pop_used(&dma), Some(Err(NetError::BadResponse)), "repeated head");
        assert_eq!(q.free_descriptors(), 4);
    }
}
