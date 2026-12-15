//! TRB rings, one 4 KiB page each (256 TRBs).
//!
//! A [`Producer`] (command or transfer ring) ends in a Link TRB back to its
//! start with *toggle cycle* set: the driver writes TRBs with its producer
//! cycle state and flips it each time it passes the link. The [`EventRing`]
//! is consumed: a TRB is new while its cycle bit equals the consumer cycle
//! state, which flips at the end of the (single) segment. A TRB is written
//! parameter, status, then the control word carrying the cycle bit, so the
//! controller never sees a half-written TRB as valid.

use crate::spec::{Trb, trb};
use crate::{Dma, PAGE, UsbError};

/// TRBs per ring page.
pub const TRBS: usize = (PAGE / 16) as usize;

/// Write `t` at `iova + 16 * index`, the control word (cycle) last.
fn write_trb(dma: &mut impl Dma, iova: u64, index: usize, t: Trb) -> bool {
    let off = 16 * index as u64;
    dma.write_u64(iova, off, t.param)
        && dma.write_u32(iova, off + 8, t.status)
        && dma.write_u32(iova, off + 12, t.control)
}

/// Read the TRB at `iova + 16 * index`.
fn read_trb(dma: &impl Dma, iova: u64, index: usize) -> Option<Trb> {
    let off = 16 * index as u64;
    // Control first: only a valid cycle bit makes the rest meaningful.
    let control = dma.read_u32(iova, off + 12)?;
    Some(Trb { param: dma.read_u64(iova, off)?, status: dma.read_u32(iova, off + 8)?, control })
}

/// A command or transfer ring.
#[derive(Debug)]
pub struct Producer {
    page: u64,
    enqueue: usize,
    cycle: bool,
    /// TRBs ever pushed.
    pub pushed: u64,
    /// Times the producer passed the Link TRB.
    pub wraps: u64,
}

impl Producer {
    /// A fresh ring (all TRBs zero, so none is valid for cycle 1) ending in
    /// a toggling Link TRB.
    pub fn new(dma: &mut impl Dma) -> Result<Self, UsbError> {
        let page = dma.alloc_page().ok_or(UsbError::Dma)?;
        let link = Trb { param: page, status: 0, control: trb::with_kind(trb::LINK) | trb::TOGGLE };
        if !write_trb(dma, page, TRBS - 1, link) {
            dma.free_page(page);
            return Err(UsbError::Dma);
        }
        Ok(Self { page, enqueue: 0, cycle: true, pushed: 0, wraps: 0 })
    }

    /// IOVA of the ring page.
    pub fn base(&self) -> u64 {
        self.page
    }

    /// The enqueue pointer with the producer cycle state in bit 0 (what a
    /// CRCR or a Set TR Dequeue Pointer wants).
    pub fn dequeue_pointer(&self) -> u64 {
        (self.page + 16 * self.enqueue as u64) | u64::from(self.cycle)
    }

    /// Index of the TRB at IOVA `ptr` in this ring.
    pub fn index_of(&self, ptr: u64) -> Option<usize> {
        let off = ptr.checked_sub(self.page)?;
        (off < PAGE && off % 16 == 0).then_some((off / 16) as usize)
    }

    /// Append `t` (its cycle bit set by the ring); returns its IOVA. When
    /// the last usable slot is filled, the Link TRB is handed to the
    /// controller with the current cycle and the cycle flips; it carries
    /// `t`'s chain bit, so a TD that wraps stays one TD (xHCI 4.11.5.1).
    pub fn push(&mut self, dma: &mut impl Dma, mut t: Trb) -> Result<u64, UsbError> {
        t.control = (t.control & !trb::CYCLE) | u32::from(self.cycle);
        let at = self.page + 16 * self.enqueue as u64;
        if !write_trb(dma, self.page, self.enqueue, t) {
            return Err(UsbError::Dma);
        }
        self.pushed += 1;
        self.enqueue += 1;
        if self.enqueue == TRBS - 1 {
            let link = Trb {
                param: self.page,
                status: 0,
                control: trb::with_kind(trb::LINK) | trb::TOGGLE | (t.control & trb::CHAIN) | u32::from(self.cycle),
            };
            if !write_trb(dma, self.page, TRBS - 1, link) {
                return Err(UsbError::Dma);
            }
            self.enqueue = 0;
            self.cycle = !self.cycle;
            self.wraps += 1;
        }
        Ok(at)
    }

    /// Free the page (the controller must no longer use the ring).
    pub fn free(self, dma: &mut impl Dma) {
        dma.free_page(self.page);
    }
}

/// Interrupter 0's event ring: one segment page plus its one-entry ERST.
#[derive(Debug)]
pub struct EventRing {
    segment: u64,
    erst: u64,
    dequeue: usize,
    cycle: bool,
    /// Events consumed.
    pub consumed: u64,
    /// Times the consumer wrapped.
    pub wraps: u64,
}

impl EventRing {
    /// A zeroed segment and its segment table.
    pub fn new(dma: &mut impl Dma) -> Result<Self, UsbError> {
        let segment = dma.alloc_page().ok_or(UsbError::Dma)?;
        let Some(erst) = dma.alloc_page() else {
            dma.free_page(segment);
            return Err(UsbError::Dma);
        };
        if !(dma.write_u64(erst, 0, segment) && dma.write_u32(erst, 8, TRBS as u32)) {
            dma.free_page(segment);
            dma.free_page(erst);
            return Err(UsbError::Dma);
        }
        Ok(Self { segment, erst, dequeue: 0, cycle: true, consumed: 0, wraps: 0 })
    }

    /// IOVA of the segment table.
    pub fn table(&self) -> u64 {
        self.erst
    }

    /// The dequeue pointer for ERDP (without EHB).
    pub fn dequeue_pointer(&self) -> u64 {
        self.segment + 16 * self.dequeue as u64
    }

    /// The next event, if the controller wrote one.
    pub fn next(&mut self, dma: &impl Dma) -> Option<Trb> {
        let t = read_trb(dma, self.segment, self.dequeue)?;
        if (t.control & trb::CYCLE != 0) != self.cycle {
            return None;
        }
        self.consumed += 1;
        self.dequeue += 1;
        if self.dequeue == TRBS {
            self.dequeue = 0;
            self.cycle = !self.cycle;
            self.wraps += 1;
        }
        Some(t)
    }

    /// Free both pages (the interrupter must be stopped).
    pub fn free(self, dma: &mut impl Dma) {
        dma.free_page(self.segment);
        dma.free_page(self.erst);
    }
}
