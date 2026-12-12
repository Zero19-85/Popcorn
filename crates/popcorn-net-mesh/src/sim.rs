//! A simulated VirtIO-Net (host tests): register file, split-virtqueue
//! processing of the receive and transmit queues, over simulated DMA memory
//! with an IOMMU model (an access to an IOVA nothing is mapped at is a
//! *fault*: counted, and the access fails), and a hub that carries frames
//! between devices like QEMU's `-netdev hub`.

use std::cell::RefCell;
use std::collections::{BTreeMap, VecDeque};
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::AtomicU64;
use std::vec::Vec;

use crate::virtio_net::{F_ACCESS_PLATFORM, F_MAC, F_VERSION_1, HDR_LEN, NO_VECTOR, RXQ, TXQ};
use crate::{Area, Dma, InterruptRouter, PAGE, Transport, Window, read_area, write_area};

/// Shared memory for tests.
#[derive(Clone, Debug)]
pub struct SimArea(Arc<Vec<AtomicU64>>);

impl SimArea {
    /// `pages` zeroed pages.
    pub fn new(pages: usize) -> Self {
        Self(Arc::new((0..pages * 512).map(|_| AtomicU64::new(0)).collect()))
    }

    /// Handles alive.
    pub fn handles(&self) -> usize {
        Arc::strong_count(&self.0)
    }
}

impl Area for SimArea {
    fn pages(&self) -> usize {
        self.0.len() / 512
    }
    fn words(&self) -> &[AtomicU64] {
        &self.0
    }
}

#[derive(Default)]
struct Mem {
    pages: BTreeMap<u64, Vec<u8>>,
    /// IOVA page -> (area, page index, device-writable).
    shared: BTreeMap<u64, (SimArea, usize, bool)>,
    next: u64,
    faults: u64,
}

/// Simulated DMA memory (a cloneable handle; the device shares it).
#[derive(Clone, Default)]
pub struct SimDma(Rc<RefCell<Mem>>);

impl SimDma {
    /// Driver pages allocated now.
    pub fn pages(&self) -> usize {
        self.0.borrow().pages.len()
    }

    /// Shared pages mapped for the device now.
    pub fn mapped(&self) -> usize {
        self.0.borrow().shared.len()
    }

    /// Device accesses the IOMMU model blocked.
    pub fn faults(&self) -> u64 {
        self.0.borrow().faults
    }

    /// Device-side read (translated; `false` = blocked).
    pub(crate) fn dev_read(&self, iova: u64, out: &mut [u8]) -> bool {
        let mut m = self.0.borrow_mut();
        for (i, b) in out.iter_mut().enumerate() {
            let a = iova + i as u64;
            let (page, off) = (a & !(PAGE - 1), (a % PAGE) as usize);
            if let Some(p) = m.pages.get(&page) {
                *b = p[off];
            } else if let Some((area, idx, _)) = m.shared.get(&page) {
                let mut x = [0u8];
                read_area(area.words(), idx * PAGE as usize + off, &mut x);
                *b = x[0];
            } else {
                m.faults += 1;
                return false;
            }
        }
        true
    }

    /// Device-side write.
    pub(crate) fn dev_write(&self, iova: u64, data: &[u8]) -> bool {
        let mut m = self.0.borrow_mut();
        for (i, &v) in data.iter().enumerate() {
            let a = iova + i as u64;
            let (page, off) = (a & !(PAGE - 1), (a % PAGE) as usize);
            if let Some(p) = m.pages.get_mut(&page) {
                p[off] = v;
            } else if let Some((area, idx, true)) = m.shared.get(&page) {
                write_area(area.words(), idx * PAGE as usize + off, &[v]);
            } else {
                m.faults += 1;
                return false;
            }
        }
        true
    }

    fn dev_u16(&self, iova: u64) -> Option<u16> {
        let mut b = [0u8; 2];
        self.dev_read(iova, &mut b).then(|| u16::from_le_bytes(b))
    }

    fn dev_u32(&self, iova: u64) -> Option<u32> {
        let mut b = [0u8; 4];
        self.dev_read(iova, &mut b).then(|| u32::from_le_bytes(b))
    }

    fn dev_u64(&self, iova: u64) -> Option<u64> {
        let mut b = [0u8; 8];
        self.dev_read(iova, &mut b).then(|| u64::from_le_bytes(b))
    }

    fn cpu<R>(&self, iova: u64, off: u64, len: u64, f: impl FnOnce(&mut [u8]) -> R) -> Option<R> {
        if off.checked_add(len)? > PAGE {
            return None;
        }
        let mut m = self.0.borrow_mut();
        let p = m.pages.get_mut(&iova)?;
        Some(f(&mut p[off as usize..(off + len) as usize]))
    }
}

impl Dma for SimDma {
    type Area = SimArea;

    fn alloc_page(&mut self) -> Option<u64> {
        let mut m = self.0.borrow_mut();
        m.next += 1;
        let iova = 0x1_0000_0000 + m.next * PAGE;
        m.pages.insert(iova, std::vec![0; PAGE as usize]);
        Some(iova)
    }
    fn free_page(&mut self, iova: u64) {
        self.0.borrow_mut().pages.remove(&iova);
    }
    fn read_u16(&self, iova: u64, off: u64) -> Option<u16> {
        if off % 2 != 0 {
            return None;
        }
        self.cpu(iova, off, 2, |b| u16::from_le_bytes([b[0], b[1]]))
    }
    fn read_u32(&self, iova: u64, off: u64) -> Option<u32> {
        if off % 4 != 0 {
            return None;
        }
        self.cpu(iova, off, 4, |b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }
    fn write_u16(&mut self, iova: u64, off: u64, v: u16) -> bool {
        off % 2 == 0 && self.cpu(iova, off, 2, |b| b.copy_from_slice(&v.to_le_bytes())).is_some()
    }
    fn write_u32(&mut self, iova: u64, off: u64, v: u32) -> bool {
        off % 4 == 0 && self.cpu(iova, off, 4, |b| b.copy_from_slice(&v.to_le_bytes())).is_some()
    }
    fn write_u64(&mut self, iova: u64, off: u64, v: u64) -> bool {
        off % 8 == 0 && self.cpu(iova, off, 8, |b| b.copy_from_slice(&v.to_le_bytes())).is_some()
    }
    fn write_bytes(&mut self, iova: u64, off: u64, data: &[u8]) -> bool {
        self.cpu(iova, off, data.len() as u64, |b| b.copy_from_slice(data)).is_some()
    }
    fn alloc_area(&mut self, pages: usize) -> Option<SimArea> {
        Some(SimArea::new(pages))
    }
    fn map_area(&mut self, area: &SimArea, writable: bool) -> Option<u64> {
        let mut m = self.0.borrow_mut();
        m.next += 1 + area.pages() as u64;
        let base = 0x2_0000_0000 + m.next * PAGE;
        for i in 0..area.pages() {
            m.shared.insert(base + i as u64 * PAGE, (area.clone(), i, writable));
        }
        Some(base)
    }
    fn unmap_area(&mut self, iova: u64, pages: usize) -> bool {
        let mut m = self.0.borrow_mut();
        (0..pages).all(|i| m.shared.remove(&(iova + i as u64 * PAGE)).is_some())
    }
    fn mapped_pages(&self) -> usize {
        let m = self.0.borrow();
        m.pages.len() + m.shared.len()
    }
}

#[derive(Clone, Copy, Default)]
struct Queue {
    size: u16,
    desc: u64,
    driver: u64,
    device: u64,
    vector: u16,
    enabled: bool,
    last_avail: u16,
    used_idx: u16,
}

/// What the simulated device does.
#[derive(Clone, Copy)]
pub struct Behaviour {
    /// Features offered.
    pub features: u64,
    /// MAC in the configuration.
    pub mac: [u8; 6],
}

impl Default for Behaviour {
    fn default() -> Self {
        Self { features: F_VERSION_1 | F_ACCESS_PLATFORM | F_MAC, mac: [0x52, 0x54, 0, 0x12, 0x34, 0x56] }
    }
}

struct Dev {
    b: Behaviour,
    dma: SimDma,
    status: u8,
    dfsel: u32,
    gfsel: u32,
    driver_features: u64,
    qsel: u16,
    queues: [Queue; 2],
    /// Frames transmitted (to the hub).
    out: VecDeque<Vec<u8>>,
    /// Frames waiting for a receive buffer.
    inbox: VecDeque<Vec<u8>>,
    interrupts: u64,
    resets: u64,
    /// Every frame the device put on the wire.
    wire: Vec<Vec<u8>>,
}

impl Dev {
    fn q(&mut self) -> Option<&mut Queue> {
        self.queues.get_mut(usize::from(self.qsel))
    }

    fn running(&self) -> bool {
        self.status & 4 != 0
    }

    /// Next available head of queue `qi` (descriptor address, length).
    fn next_avail(&mut self, qi: usize) -> Option<(u16, u64, u32)> {
        let q = self.queues[qi];
        if !q.enabled || q.size == 0 {
            return None;
        }
        let idx = self.dma.dev_u16(q.driver + 2)?;
        if idx == q.last_avail {
            return None;
        }
        let head = self.dma.dev_u16(q.driver + 4 + 2 * u64::from(q.last_avail % q.size))?;
        self.queues[qi].last_avail = q.last_avail.wrapping_add(1);
        let d = q.desc + 16 * u64::from(head);
        Some((head, self.dma.dev_u64(d)?, self.dma.dev_u32(d + 8)?))
    }

    fn complete(&mut self, qi: usize, head: u16, len: u32) {
        let q = self.queues[qi];
        let slot = u64::from(q.used_idx % q.size);
        let dma = self.dma.clone();
        dma.dev_write(q.device + 4 + 8 * slot, &u32::from(head).to_le_bytes());
        dma.dev_write(q.device + 8 + 8 * slot, &len.to_le_bytes());
        self.queues[qi].used_idx = q.used_idx.wrapping_add(1);
        dma.dev_write(q.device + 2, &self.queues[qi].used_idx.to_le_bytes());
        if q.vector != NO_VECTOR {
            self.interrupts += 1;
        }
    }

    fn transmit(&mut self) {
        while let Some((head, addr, len)) = self.next_avail(usize::from(TXQ)) {
            let mut buf = std::vec![0u8; len as usize];
            if self.dma.dev_read(addr, &mut buf) && buf.len() > HDR_LEN {
                let frame = buf[HDR_LEN..].to_vec();
                self.wire.push(frame.clone());
                self.out.push_back(frame);
            }
            self.complete(usize::from(TXQ), head, 0);
        }
    }

    fn receive(&mut self) {
        while !self.inbox.is_empty() {
            let Some((head, addr, len)) = self.next_avail(usize::from(RXQ)) else { break };
            let frame = self.inbox.pop_front().expect("non-empty");
            let mut buf = std::vec![0u8; HDR_LEN];
            buf.extend_from_slice(&frame);
            let n = if buf.len() <= len as usize && self.dma.dev_write(addr, &buf) { buf.len() as u32 } else { 0 };
            self.complete(usize::from(RXQ), head, n);
        }
    }

    fn reset(&mut self) {
        self.status = 0;
        self.queues = [Queue::default(); 2];
        self.driver_features = 0;
        self.resets += 1;
    }
}

/// The device as the driver sees it.
pub struct SimNet(Rc<RefCell<Dev>>);

/// The test's handle on a simulated device.
#[derive(Clone)]
pub struct SimHandle(Rc<RefCell<Dev>>);

impl SimHandle {
    /// MSI-X interrupts raised.
    pub fn interrupts(&self) -> u64 {
        self.0.borrow().interrupts
    }

    /// Resets seen.
    pub fn resets(&self) -> u64 {
        self.0.borrow().resets
    }

    /// Every frame this device put on the wire.
    pub fn wire(&self) -> Vec<Vec<u8>> {
        self.0.borrow().wire.clone()
    }

    /// Inject a frame as if it arrived from the wire.
    pub fn inject(&self, frame: Vec<u8>) {
        let mut d = self.0.borrow_mut();
        d.inbox.push_back(frame);
        if d.running() {
            d.receive();
        }
    }

    /// Negotiated driver features.
    pub fn driver_features(&self) -> u64 {
        self.0.borrow().driver_features
    }
}

/// A simulated device with its DMA memory.
pub fn device(b: Behaviour) -> (SimNet, SimHandle, SimDma) {
    let dma = SimDma::default();
    let d = Rc::new(RefCell::new(Dev {
        b,
        dma: dma.clone(),
        status: 0,
        dfsel: 0,
        gfsel: 0,
        driver_features: 0,
        qsel: 0,
        queues: [Queue { vector: NO_VECTOR, ..Queue::default() }; 2],
        out: VecDeque::new(),
        inbox: VecDeque::new(),
        interrupts: 0,
        resets: 0,
        wire: Vec::new(),
    }));
    (SimNet(d.clone()), SimHandle(d), dma)
}

/// Carry every transmitted frame to every other device on the hub (and
/// let them receive). Returns frames carried.
pub fn pump(hub: &[SimHandle]) -> usize {
    let mut n = 0;
    for (i, from) in hub.iter().enumerate() {
        let frames: Vec<Vec<u8>> = from.0.borrow_mut().out.drain(..).collect();
        for f in frames {
            n += 1;
            for (j, to) in hub.iter().enumerate() {
                if i != j {
                    to.inject(f.clone());
                }
            }
        }
    }
    n
}

impl Transport for SimNet {
    fn read8(&self, w: Window, off: u64) -> Option<u8> {
        let d = self.0.borrow();
        match (w, off) {
            (Window::Common, 0x14) => Some(d.status),
            (Window::Device, 0..=5) => Some(d.b.mac[off as usize]),
            _ => None,
        }
    }
    fn read16(&self, w: Window, off: u64) -> Option<u16> {
        let mut d = self.0.borrow_mut();
        if w != Window::Common {
            return None;
        }
        match off {
            0x12 => Some(2),
            0x16 => Some(d.qsel),
            0x18 => d.q().map(|q| if q.size == 0 { 128 } else { q.size }),
            0x1a => d.q().map(|q| q.vector),
            0x1e => Some(d.qsel),
            _ => None,
        }
    }
    fn read32(&self, w: Window, off: u64) -> Option<u32> {
        let d = self.0.borrow();
        match (w, off) {
            (Window::Common, 0x04) => Some((d.b.features >> (32 * d.dfsel)) as u32),
            _ => None,
        }
    }
    fn write8(&mut self, w: Window, off: u64, v: u8) -> bool {
        let mut d = self.0.borrow_mut();
        match (w, off) {
            (Window::Common, 0x14) => {
                if v == 0 {
                    d.reset();
                } else {
                    // FEATURES_OK only if the negotiated set is acceptable.
                    let mut v = v;
                    if v & 8 != 0 && d.driver_features & !d.b.features != 0 {
                        v &= !8;
                    }
                    d.status = v;
                }
                true
            }
            _ => false,
        }
    }
    fn write16(&mut self, w: Window, off: u64, v: u16) -> bool {
        let mut d = self.0.borrow_mut();
        if w != Window::Common {
            return false;
        }
        match off {
            0x10 => true,
            0x16 => {
                d.qsel = v;
                true
            }
            0x18 => d.q().map(|q| q.size = v).is_some(),
            0x1a => d.q().map(|q| q.vector = v).is_some(),
            0x1c => d.q().map(|q| q.enabled = v == 1).is_some(),
            _ => false,
        }
    }
    fn write32(&mut self, w: Window, off: u64, v: u32) -> bool {
        let mut d = self.0.borrow_mut();
        if w != Window::Common {
            return false;
        }
        let set = |x: &mut u64, hi: bool| {
            *x = if hi { (*x & 0xffff_ffff) | (u64::from(v) << 32) } else { (*x & !0xffff_ffff) | u64::from(v) }
        };
        match off {
            0x00 => d.dfsel = v,
            0x08 => d.gfsel = v,
            0x0c => {
                let hi = d.gfsel == 1;
                set(&mut d.driver_features, hi);
            }
            0x20..=0x37 => {
                let hi = off % 8 == 4;
                let Some(q) = d.q() else { return false };
                match off & !7 {
                    0x20 => set(&mut q.desc, hi),
                    0x28 => set(&mut q.driver, hi),
                    _ => set(&mut q.device, hi),
                }
            }
            _ => return false,
        }
        true
    }
    fn notify(&mut self, _notify_off: u16, queue: u16) -> bool {
        let mut d = self.0.borrow_mut();
        if !d.running() {
            return true;
        }
        match queue {
            TXQ => d.transmit(),
            RXQ => d.receive(),
            _ => return false,
        }
        true
    }
}

/// Routes MSI-X entries to fake vectors.
#[derive(Default)]
pub struct SimRouter {
    /// Refuse every route (polling).
    pub refuse: bool,
    /// Routed entries.
    pub routed: Vec<u16>,
}

impl InterruptRouter for SimRouter {
    fn route(&mut self, entry: u16) -> Option<u8> {
        if self.refuse {
            return None;
        }
        self.routed.push(entry);
        Some(0x40 + entry as u8)
    }
    fn release(&mut self) {
        self.routed.clear();
    }
}
