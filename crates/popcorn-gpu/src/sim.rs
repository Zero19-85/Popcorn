//! A simulated VirtIO-GPU (host tests): register file, split-virtqueue
//! processing and the 2D command set, over simulated DMA memory with an
//! IOMMU model (an access to an IOVA nothing is mapped at is a *fault*: it is
//! counted and the access fails, as the real IOMMU blocks it).

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::rc::Rc;
use std::vec::Vec;

use crate::proto::{self, Command, MemEntry, Response};
use crate::soft::SoftMemory;
use crate::virtio_gpu::{F_ACCESS_PLATFORM, F_EDID, F_VERSION_1, NO_VECTOR, STATUS_FEATURES_OK};
use crate::virtqueue::{DESC_NEXT, DESC_WRITE};
use crate::{Dma, InterruptRouter, Memory, PAGE, Platform, Rect, Transport, Window};

#[derive(Default)]
struct Mem {
    pages: BTreeMap<u64, Vec<u8>>,
    shared: BTreeMap<u64, (SoftMemory, usize)>,
    next: u64,
    faults: u64,
}

impl Mem {
    /// Resolve a device access to `iova`: (kind, page key, offset).
    fn with_byte<R>(&mut self, iova: u64, f: impl FnOnce(&mut u8) -> R) -> Option<R> {
        let page = iova & !(PAGE - 1);
        let off = (iova - page) as usize;
        if let Some(p) = self.pages.get_mut(&page) {
            return Some(f(&mut p[off]));
        }
        if let Some((m, i)) = self.shared.get(&page) {
            let mut b = [0u8];
            let at = *i as u64 * PAGE + off as u64;
            m.read_bytes(at, &mut b);
            let r = f(&mut b[0]);
            m.write_bytes(at, &b);
            return Some(r);
        }
        self.faults += 1;
        None
    }
}

/// Simulated DMA memory (a cloneable handle; the device shares it).
#[derive(Clone, Default)]
pub struct SimDma(Rc<RefCell<Mem>>);

impl SimDma {
    /// Driver pages allocated now.
    pub fn pages(&self) -> usize {
        self.0.borrow().pages.len()
    }

    /// Shared-memory pages mapped for the device now.
    pub fn mapped(&self) -> usize {
        self.0.borrow().shared.len()
    }

    /// Device accesses the IOMMU model blocked.
    pub fn faults(&self) -> u64 {
        self.0.borrow().faults
    }

    /// Device-side read (translated; `None` = blocked).
    fn dev_read(&self, iova: u64, out: &mut [u8]) -> bool {
        let mut m = self.0.borrow_mut();
        for (i, b) in out.iter_mut().enumerate() {
            match m.with_byte(iova + i as u64, |x| *x) {
                Some(v) => *b = v,
                None => return false,
            }
        }
        true
    }

    /// Device-side write.
    fn dev_write(&self, iova: u64, data: &[u8]) -> bool {
        let mut m = self.0.borrow_mut();
        data.iter().enumerate().all(|(i, &v)| m.with_byte(iova + i as u64, |x| *x = v).is_some())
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
    type Memory = SoftMemory;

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
    fn read_bytes(&self, iova: u64, off: u64, out: &mut [u8]) -> bool {
        self.cpu(iova, off, out.len() as u64, |b| out.copy_from_slice(b)).is_some()
    }
    fn write_bytes(&mut self, iova: u64, off: u64, data: &[u8]) -> bool {
        self.cpu(iova, off, data.len() as u64, |b| b.copy_from_slice(data)).is_some()
    }
    fn alloc_memory(&mut self, pages: usize) -> Option<SoftMemory> {
        Some(SoftMemory::new(pages))
    }
    fn map_memory(&mut self, mem: &SoftMemory, _writable: bool) -> Option<u64> {
        let mut m = self.0.borrow_mut();
        m.next += 1;
        let base = 0x10_0000_0000 + m.next * (1 << 24);
        for i in 0..mem.pages() {
            m.shared.insert(base + i as u64 * PAGE, (mem.clone(), i));
        }
        Some(base)
    }
    fn unmap_memory(&mut self, iova: u64, pages: usize) -> bool {
        let mut m = self.0.borrow_mut();
        (0..pages).all(|i| m.shared.remove(&(iova + i as u64 * PAGE)).is_some())
    }
}

/// Device behaviour switches.
#[derive(Clone, Copy, Debug)]
pub struct Behaviour {
    /// Features offered.
    pub features: u64,
    /// Accept FEATURES_OK.
    pub accept_features: bool,
    /// Complete commands when notified (otherwise only when the platform
    /// waits, i.e. "after the interrupt").
    pub immediate: bool,
    /// Never complete anything.
    pub dead: bool,
    /// Max queue size.
    pub queue_max: u16,
}

impl Default for Behaviour {
    fn default() -> Self {
        Self {
            features: F_VERSION_1 | F_ACCESS_PLATFORM | F_EDID,
            accept_features: true,
            immediate: true,
            dead: false,
            queue_max: 256,
        }
    }
}

#[derive(Clone)]
struct Queue {
    size: u16,
    desc: u64,
    driver: u64,
    device: u64,
    msix: u16,
    enabled: bool,
    last_avail: u16,
}

impl Default for Queue {
    fn default() -> Self {
        Self { size: 0, desc: 0, driver: 0, device: 0, msix: NO_VECTOR, enabled: false, last_avail: 0 }
    }
}

struct Res {
    width: u32,
    height: u32,
    backing: Vec<MemEntry>,
    image: Vec<u32>,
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
    msix_config: u16,
    scanouts: Vec<(u32, u32)>,
    resources: BTreeMap<u32, Res>,
    shown: Vec<Option<(u32, Rect)>>,
    interrupts: u64,
    log: Vec<u32>,
}

impl Dev {
    fn process(&mut self) {
        if self.b.dead || self.status & 4 == 0 {
            return;
        }
        let q = self.queues[0].clone();
        if !q.enabled || q.size == 0 {
            return;
        }
        let Some(avail_idx) = self.dma.dev_u16(q.driver + 2) else { return };
        let mut last = q.last_avail;
        while last != avail_idx {
            let head = self.dma.dev_u16(q.driver + 4 + 2 * u64::from(last % q.size)).unwrap_or(0);
            last = last.wrapping_add(1);
            // Walk the chain.
            let (mut input, mut outs) = (Vec::new(), Vec::new());
            let mut d = head;
            for _ in 0..q.size {
                let base = q.desc + 16 * u64::from(d);
                let (addr, len) = (self.dma.dev_u64(base).unwrap_or(0), self.dma.dev_u32(base + 8).unwrap_or(0));
                let (flags, next) =
                    (self.dma.dev_u16(base + 12).unwrap_or(0), self.dma.dev_u16(base + 14).unwrap_or(0));
                if flags & DESC_WRITE != 0 {
                    outs.push((addr, len));
                } else {
                    let mut b = std::vec![0u8; len as usize];
                    self.dma.dev_read(addr, &mut b);
                    input.extend_from_slice(&b);
                }
                if flags & DESC_NEXT == 0 {
                    break;
                }
                d = next;
            }
            let resp = self.execute(&input).encode();
            let mut written = 0u32;
            let mut rest = &resp[..];
            for (addr, len) in outs {
                let n = rest.len().min(len as usize);
                if self.dma.dev_write(addr, &rest[..n]) {
                    written += n as u32;
                }
                rest = &rest[n..];
            }
            // Used ring.
            let used_idx = self.dma.dev_u16(q.device + 2).unwrap_or(0);
            let slot = q.device + 4 + 8 * u64::from(used_idx % q.size);
            self.dma.dev_write(slot, &u32::from(head).to_le_bytes());
            self.dma.dev_write(slot + 4, &written.to_le_bytes());
            self.dma.dev_write(q.device + 2, &used_idx.wrapping_add(1).to_le_bytes());
            if q.msix != NO_VECTOR {
                self.interrupts += 1;
            }
        }
        self.queues[0].last_avail = last;
    }

    fn execute(&mut self, input: &[u8]) -> Response {
        let Some(cmd) = Command::decode(input) else { return Response::Err(proto::RESP_ERR_UNSPEC) };
        self.log.push(cmd.kind());
        let res_err = Response::Err(proto::RESP_ERR_INVALID_RESOURCE_ID);
        match cmd {
            Command::GetDisplayInfo => {
                Response::DisplayInfo(self.scanouts.iter().map(|&(w, h)| (Rect::new(0, 0, w, h), true)).collect())
            }
            Command::GetEdid { .. } => Response::Edid(std::vec![0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0]),
            Command::ResourceCreate2d { resource, width, height, .. } => {
                if resource == 0 || self.resources.contains_key(&resource) {
                    return res_err;
                }
                self.resources.insert(
                    resource,
                    Res { width, height, backing: Vec::new(), image: std::vec![0; (width * height) as usize] },
                );
                Response::Ok
            }
            Command::ResourceUnref { resource } => {
                if self.resources.remove(&resource).is_none() {
                    return res_err;
                }
                for s in self.shown.iter_mut() {
                    if s.is_some_and(|x| x.0 == resource) {
                        *s = None;
                    }
                }
                Response::Ok
            }
            Command::ResourceAttachBacking { resource, entries } => {
                // Like QEMU: map every entry now; a failure is an error.
                for e in &entries {
                    let mut probe = [0u8];
                    let ends = e.addr + u64::from(e.length.max(1)) - 1;
                    if !self.dma.dev_read(e.addr, &mut probe) || !self.dma.dev_read(ends, &mut probe) {
                        return Response::Err(proto::RESP_ERR_UNSPEC);
                    }
                }
                let Some(r) = self.resources.get_mut(&resource) else { return res_err };
                r.backing = entries;
                Response::Ok
            }
            Command::ResourceDetachBacking { resource } => match self.resources.get_mut(&resource) {
                Some(r) => {
                    r.backing.clear();
                    Response::Ok
                }
                None => res_err,
            },
            Command::SetScanout { rect, scanout, resource } => {
                let Some(slot) = self.shown.get_mut(scanout as usize) else {
                    return Response::Err(proto::RESP_ERR_INVALID_SCANOUT_ID);
                };
                if resource == 0 {
                    *slot = None;
                    return Response::Ok;
                }
                let Some(r) = self.resources.get(&resource) else { return res_err };
                if !rect.fits(r.width, r.height) {
                    return Response::Err(proto::RESP_ERR_INVALID_PARAMETER);
                }
                *slot = Some((resource, rect));
                Response::Ok
            }
            Command::TransferToHost2d { rect, offset, resource } => {
                let dma = self.dma.clone();
                let Some(r) = self.resources.get_mut(&resource) else { return res_err };
                if !rect.fits(r.width, r.height) || r.backing.is_empty() {
                    return Response::Err(proto::RESP_ERR_INVALID_PARAMETER);
                }
                let stride = u64::from(r.width) * 4;
                for y in 0..rect.height {
                    for x in 0..rect.width {
                        let at = offset + u64::from(y) * stride + u64::from(x) * 4;
                        // Scatter-gather through the backing entries.
                        let mut off = at;
                        let mut px = None;
                        for e in &r.backing {
                            if off < u64::from(e.length) {
                                let mut b = [0u8; 4];
                                if dma.dev_read(e.addr + off, &mut b) {
                                    px = Some(u32::from_le_bytes(b));
                                }
                                break;
                            }
                            off -= u64::from(e.length);
                        }
                        let Some(px) = px else { return Response::Err(proto::RESP_ERR_UNSPEC) };
                        r.image[((rect.y + y) * r.width + rect.x + x) as usize] = px;
                    }
                }
                Response::Ok
            }
            Command::ResourceFlush { resource, .. } => {
                if self.resources.contains_key(&resource) {
                    Response::Ok
                } else {
                    res_err
                }
            }
            _ => Response::Err(proto::RESP_ERR_UNSPEC),
        }
    }
}

/// Handle to the simulated device: the driver's [`Transport`].
#[derive(Clone)]
pub struct SimGpu(Rc<RefCell<Dev>>);

impl SimGpu {
    /// A device with the given displays over `dma`.
    pub fn new(dma: &SimDma, scanouts: &[(u32, u32)], b: Behaviour) -> Self {
        Self(Rc::new(RefCell::new(Dev {
            b,
            dma: dma.clone(),
            status: 0,
            dfsel: 0,
            gfsel: 0,
            driver_features: 0,
            qsel: 0,
            queues: Default::default(),
            msix_config: NO_VECTOR,
            scanouts: scanouts.to_vec(),
            resources: BTreeMap::new(),
            shown: std::vec![None; scanouts.len()],
            interrupts: 0,
            log: Vec::new(),
        })))
    }

    /// The platform to pass the driver (shares the device).
    pub fn platform(&self) -> SimPlatform {
        SimPlatform { dev: self.clone(), now: Rc::new(RefCell::new(0)) }
    }

    /// Device status register.
    pub fn status(&self) -> u8 {
        self.0.borrow().status
    }

    /// Negotiated driver features.
    pub fn driver_features(&self) -> u64 {
        self.0.borrow().driver_features
    }

    /// Interrupts raised.
    pub fn interrupts(&self) -> u64 {
        self.0.borrow().interrupts
    }

    /// Resources alive on the device.
    pub fn resources(&self) -> usize {
        self.0.borrow().resources.len()
    }

    /// Commands executed (type codes).
    pub fn log(&self) -> Vec<u32> {
        self.0.borrow().log.clone()
    }

    /// Displayed pixel `(x, y)` of `scanout`.
    pub fn pixel(&self, scanout: usize, x: u32, y: u32) -> Option<u32> {
        let d = self.0.borrow();
        let (res, rect) = d.shown.get(scanout).copied().flatten()?;
        let r = d.resources.get(&res)?;
        r.image.get(((rect.y + y) * r.width + rect.x + x) as usize).copied()
    }

    /// What scanout `i` shows.
    pub fn shown(&self, i: usize) -> Option<(u32, Rect)> {
        self.0.borrow().shown.get(i).copied().flatten()
    }

    /// Change the behaviour.
    pub fn set(&self, f: impl FnOnce(&mut Behaviour)) {
        f(&mut self.0.borrow_mut().b);
    }
}

impl Transport for SimGpu {
    fn read8(&self, w: Window, off: u64) -> Option<u8> {
        let d = self.0.borrow();
        match (w, off) {
            (Window::Common, 0x14) => Some(d.status),
            (Window::Common, 0x15) => Some(0),
            (Window::Isr, 0) => Some(0),
            _ => None,
        }
    }
    fn read16(&self, w: Window, off: u64) -> Option<u16> {
        let d = self.0.borrow();
        let q = d.queues.get(usize::from(d.qsel));
        match (w, off) {
            (Window::Common, 0x10) => Some(d.msix_config),
            (Window::Common, 0x12) => Some(2),
            (Window::Common, 0x16) => Some(d.qsel),
            (Window::Common, 0x18) => Some(q.map_or(0, |q| if q.size != 0 { q.size } else { d.b.queue_max })),
            (Window::Common, 0x1a) => Some(q.map_or(NO_VECTOR, |q| q.msix)),
            (Window::Common, 0x1c) => Some(q.map_or(0, |q| u16::from(q.enabled))),
            (Window::Common, 0x1e) => Some(d.qsel),
            _ => None,
        }
    }
    fn read32(&self, w: Window, off: u64) -> Option<u32> {
        let d = self.0.borrow();
        match (w, off) {
            (Window::Common, 0x00) => Some(d.dfsel),
            (Window::Common, 0x04) => Some(if d.dfsel < 2 { (d.b.features >> (32 * d.dfsel)) as u32 } else { 0 }),
            (Window::Common, 0x08) => Some(d.gfsel),
            (Window::Device, 0) | (Window::Device, 4) => Some(0),
            (Window::Device, 8) => Some(d.scanouts.len() as u32),
            (Window::Device, 12) => Some(0),
            _ => None,
        }
    }
    fn write8(&mut self, w: Window, off: u64, v: u8) -> bool {
        let mut d = self.0.borrow_mut();
        match (w, off) {
            (Window::Common, 0x14) => {
                if v == 0 {
                    // Reset.
                    d.status = 0;
                    d.queues = Default::default();
                    d.driver_features = 0;
                    d.resources.clear();
                    for s in d.shown.iter_mut() {
                        *s = None;
                    }
                } else if v & STATUS_FEATURES_OK != 0 && d.status & STATUS_FEATURES_OK == 0 {
                    let ok = d.b.accept_features && d.driver_features & !d.b.features == 0;
                    d.status = if ok { v } else { v & !STATUS_FEATURES_OK };
                } else {
                    d.status = v;
                }
                true
            }
            _ => false,
        }
    }
    fn write16(&mut self, w: Window, off: u64, v: u16) -> bool {
        let mut d = self.0.borrow_mut();
        let qs = usize::from(d.qsel);
        match (w, off) {
            (Window::Common, 0x10) => d.msix_config = v,
            (Window::Common, 0x16) => d.qsel = v,
            (Window::Common, 0x18) if qs < 2 => d.queues[qs].size = v,
            (Window::Common, 0x1a) if qs < 2 => d.queues[qs].msix = v,
            (Window::Common, 0x1c) if qs < 2 => d.queues[qs].enabled = v == 1,
            _ => return false,
        }
        true
    }
    fn write32(&mut self, w: Window, off: u64, v: u32) -> bool {
        let mut d = self.0.borrow_mut();
        let qs = usize::from(d.qsel);
        let set = |x: &mut u64, hi: bool| {
            *x = if hi { (*x & 0xffff_ffff) | (u64::from(v) << 32) } else { (*x & !0xffff_ffff) | u64::from(v) };
        };
        match (w, off) {
            (Window::Common, 0x00) => d.dfsel = v,
            (Window::Common, 0x08) => d.gfsel = v,
            (Window::Common, 0x0c) => {
                let sel = d.gfsel;
                if sel < 2 {
                    let mask = 0xffff_ffffu64 << (32 * sel);
                    d.driver_features = (d.driver_features & !mask) | (u64::from(v) << (32 * sel));
                }
            }
            (Window::Common, o @ 0x20..=0x37) if qs < 2 => {
                let q = &mut d.queues[qs];
                let field = match o & !7 {
                    0x20 => &mut q.desc,
                    0x28 => &mut q.driver,
                    _ => &mut q.device,
                };
                set(field, o & 4 != 0);
            }
            (Window::Device, 4) => {}
            _ => return false,
        }
        true
    }
    fn notify(&mut self, _notify_off: u16, queue: u16) -> bool {
        let immediate = self.0.borrow().b.immediate;
        if queue == 0 && immediate {
            self.0.borrow_mut().process();
        }
        true
    }
}

/// Clock + interrupt wait for the simulated device: waiting "takes the
/// interrupt", i.e. lets a non-immediate device complete.
#[derive(Clone)]
pub struct SimPlatform {
    dev: SimGpu,
    now: Rc<RefCell<u64>>,
}

impl Platform for SimPlatform {
    fn now_ns(&self) -> u64 {
        let mut n = self.now.borrow_mut();
        *n += 1000;
        *n
    }
    fn wait(&mut self, ready: &mut dyn FnMut() -> bool, deadline_ns: u64) -> bool {
        self.dev.0.borrow_mut().process();
        if ready() {
            return true;
        }
        *self.now.borrow_mut() = deadline_ns + 1;
        false
    }
}

/// An MSI-X router that hands out vectors (or refuses).
#[derive(Default)]
pub struct SimRouter {
    /// Refuse routing.
    pub refuse: bool,
    /// Entries routed and not released.
    pub routed: Vec<u16>,
}

impl InterruptRouter for SimRouter {
    fn route(&mut self, entry: u16) -> Option<u8> {
        if self.refuse {
            return None;
        }
        self.routed.push(entry);
        Some(0x50 + entry as u8)
    }
    fn release(&mut self) {
        self.routed.clear();
    }
}
