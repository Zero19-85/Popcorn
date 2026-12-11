//! A simulated NVMe controller for host tests: it implements [`Registers`]
//! (BAR0) and [`DmaMemory`] (its view of host memory), executes admin and
//! NVM commands when a doorbell is written, posts completions with phase
//! tags, follows PRP lists, and records interrupts per MSI-X vector.

use alloc::collections::BTreeMap;
use alloc::rc::Rc;
use alloc::vec::Vec;
use core::cell::RefCell;
use core::sync::atomic::{AtomicU64, Ordering};

use crate::spec::{self, Command, Completion};
use crate::{Config, Controller, DmaMemory, InterruptRouter, NvmeError, PAGE, Registers, irqstat};

struct Sq {
    base: u64,
    depth: u16,
    head: u16,
    cqid: u16,
}

struct Cq {
    base: u64,
    depth: u16,
    tail: u16,
    phase: bool,
    iv: Option<u16>,
}

pub struct Sim {
    mem: BTreeMap<u64, Vec<u8>>,
    next_iova: u64,
    cc: u32,
    csts: u32,
    aqa: u32,
    asq: u64,
    acq: u64,
    sqs: BTreeMap<u16, Sq>,
    cqs: BTreeMap<u16, Cq>,
    pub disk: Vec<u8>,
    pub lba_size: usize,
    pub mqes: u16,
    pub dstrd: u32,
    pub max_queues: u16,
    pub mdts: u8,
    /// Stop processing commands (a hung controller).
    pub hang: bool,
    /// Opcodes seen, as (queue, opcode).
    pub log: Vec<(u16, u8)>,
    /// MSI-X entry -> (vector, cpu), from the test router.
    pub routes: BTreeMap<u16, (u8, usize)>,
}

impl Sim {
    pub fn new(blocks: usize, lba_size: usize) -> Rc<RefCell<Self>> {
        Rc::new(RefCell::new(Self {
            mem: BTreeMap::new(),
            next_iova: 0x1_0000_0000,
            cc: 0,
            csts: 0,
            aqa: 0,
            asq: 0,
            acq: 0,
            sqs: BTreeMap::new(),
            cqs: BTreeMap::new(),
            disk: alloc::vec![0; blocks * lba_size],
            lba_size,
            mqes: 64,
            dstrd: 0,
            max_queues: 8,
            mdts: 0,
            hang: false,
            log: Vec::new(),
            routes: BTreeMap::new(),
        }))
    }

    pub fn pages_in_use(&self) -> usize {
        self.mem.len()
    }

    fn cap(&self) -> u64 {
        u64::from(self.mqes - 1) | (1 << 16) | (2 << 24) | (u64::from(self.dstrd) << 32) | (1 << 37)
    }

    fn rd(&self, iova: u64, off: usize, out: &mut [u8]) -> bool {
        let Some(p) = self.mem.get(&(iova & !0xfff)) else { return false };
        let off = (iova & 0xfff) as usize + off;
        match p.get(off..off + out.len()) {
            Some(s) => {
                out.copy_from_slice(s);
                true
            }
            None => false,
        }
    }

    fn wr(&mut self, iova: u64, off: usize, data: &[u8]) -> bool {
        let Some(p) = self.mem.get_mut(&(iova & !0xfff)) else { return false };
        let off = (iova & 0xfff) as usize + off;
        match p.get_mut(off..off + data.len()) {
            Some(s) => {
                s.copy_from_slice(data);
                true
            }
            None => false,
        }
    }

    fn rd64(&self, iova: u64, off: usize) -> u64 {
        let mut b = [0u8; 8];
        self.rd(iova, off, &mut b);
        u64::from_le_bytes(b)
    }

    fn set_cc(&mut self, v: u32) {
        let was = self.cc & spec::CC_EN != 0;
        if v & spec::CC_EN != 0 && !was {
            let depth = |x: u32| (x & 0xfff) as u16 + 1;
            self.sqs.insert(0, Sq { base: self.asq, depth: depth(self.aqa), head: 0, cqid: 0 });
            let iv = self.routes.contains_key(&0).then_some(0);
            self.cqs.insert(0, Cq { base: self.acq, depth: depth(self.aqa >> 16), tail: 0, phase: true, iv });
            self.csts |= spec::CSTS_RDY;
        }
        if v & spec::CC_EN == 0 && was {
            self.csts &= !spec::CSTS_RDY;
            self.sqs.clear();
            self.cqs.clear();
        }
        if v & (3 << 14) != 0 {
            self.csts = (self.csts & !spec::CSTS_SHST_MASK) | spec::CSTS_SHST_DONE;
        }
        self.cc = v;
    }

    fn doorbell(&mut self, off: u64, v: u32) -> bool {
        let stride = 4u64 << self.dstrd;
        let idx = (off - spec::DOORBELL_BASE) / stride;
        let qid = (idx / 2) as u16;
        if idx % 2 == 0 && !self.hang {
            self.process(qid, v as u16);
        }
        true
    }

    fn prp_pages(&self, cmd: &Command, len: usize) -> Vec<u64> {
        let n = len.div_ceil(PAGE);
        let mut v = alloc::vec![cmd.prp1];
        if n == 2 {
            v.push(cmd.prp2);
        } else if n > 2 {
            for i in 0..n - 1 {
                v.push(self.rd64(cmd.prp2, i * 8));
            }
        }
        v
    }

    fn process(&mut self, qid: u16, tail: u16) {
        loop {
            let Some(sq) = self.sqs.get_mut(&qid) else { return };
            if sq.head == tail {
                return;
            }
            let (base, head, cqid) = (sq.base, sq.head, sq.cqid);
            sq.head = (sq.head + 1) % sq.depth;
            let new_head = sq.head;
            let mut w = [0u64; 8];
            for (i, x) in w.iter_mut().enumerate() {
                *x = self.rd64(base, usize::from(head) * 64 + i * 8);
            }
            let cmd = Command::decode(&w);
            self.log.push((qid, cmd.opcode));
            let (sct, sc, result) = if qid == 0 { self.admin(&cmd) } else { self.nvm(&cmd) };
            let Some(cq) = self.cqs.get_mut(&cqid) else { continue };
            let c = Completion { result, sq_head: new_head, sq_id: qid, cid: cmd.cid, phase: cq.phase, sct, sc };
            let (cbase, ctail, iv) = (cq.base, cq.tail, cq.iv);
            cq.tail += 1;
            if cq.tail == cq.depth {
                cq.tail = 0;
                cq.phase = !cq.phase;
            }
            let [a, b] = c.encode();
            self.wr(cbase, usize::from(ctail) * 16, &a.to_le_bytes());
            self.wr(cbase, usize::from(ctail) * 16 + 8, &b.to_le_bytes());
            if let Some((v, cpu)) = iv.and_then(|iv| self.routes.get(&iv)) {
                irqstat::record(*v, *cpu);
            }
        }
    }

    fn admin(&mut self, c: &Command) -> (u8, u8, u32) {
        match c.opcode {
            spec::admin::IDENTIFY => {
                let mut page = alloc::vec![0u8; PAGE];
                match c.cdw[0] {
                    spec::admin::CNS_CONTROLLER => {
                        page[0..2].copy_from_slice(&0x1b36u16.to_le_bytes());
                        page[4..12].copy_from_slice(b"SIM00001");
                        page[24..40].copy_from_slice(b"Popcorn Sim NVMe");
                        page[64..67].copy_from_slice(b"1.0");
                        page[77] = self.mdts;
                        page[512] = 0x66;
                        page[513] = 0x44;
                        page[516..520].copy_from_slice(&1u32.to_le_bytes());
                        page[525] = 1;
                    }
                    spec::admin::CNS_ACTIVE_NAMESPACES => page[0..4].copy_from_slice(&1u32.to_le_bytes()),
                    spec::admin::CNS_NAMESPACE if c.nsid == 1 => {
                        let blocks = (self.disk.len() / self.lba_size) as u64;
                        page[0..8].copy_from_slice(&blocks.to_le_bytes());
                        page[8..16].copy_from_slice(&blocks.to_le_bytes());
                        page[128..132].copy_from_slice(&((self.lba_size.trailing_zeros()) << 16).to_le_bytes());
                    }
                    spec::admin::CNS_NAMESPACE => {}
                    _ => return (0, 2, 0),
                }
                self.wr(c.prp1, 0, &page);
                (0, 0, 0)
            }
            spec::admin::SET_FEATURES if c.cdw[0] == spec::admin::FEATURE_NUM_QUEUES => {
                let n = u32::from(self.max_queues - 1).min(c.cdw[1] & 0xffff);
                (0, 0, (n << 16) | n)
            }
            spec::admin::CREATE_CQ => {
                let (qid, depth) = ((c.cdw[0] & 0xffff) as u16, (c.cdw[0] >> 16) as u16 + 1);
                if depth > self.mqes || qid == 0 || qid > self.max_queues {
                    return (1, 2, 0);
                }
                let iv = (c.cdw[1] & 2 != 0).then_some((c.cdw[1] >> 16) as u16);
                self.cqs.insert(qid, Cq { base: c.prp1, depth, tail: 0, phase: true, iv });
                (0, 0, 0)
            }
            spec::admin::CREATE_SQ => {
                let (qid, depth, cqid) =
                    ((c.cdw[0] & 0xffff) as u16, (c.cdw[0] >> 16) as u16 + 1, (c.cdw[1] >> 16) as u16);
                if !self.cqs.contains_key(&cqid) {
                    return (1, 0, 0);
                }
                self.sqs.insert(qid, Sq { base: c.prp1, depth, head: 0, cqid });
                (0, 0, 0)
            }
            spec::admin::DELETE_SQ => {
                self.sqs.remove(&((c.cdw[0] & 0xffff) as u16));
                (0, 0, 0)
            }
            spec::admin::DELETE_CQ => {
                self.cqs.remove(&((c.cdw[0] & 0xffff) as u16));
                (0, 0, 0)
            }
            _ => (0, 1, 0),
        }
    }

    fn nvm(&mut self, c: &Command) -> (u8, u8, u32) {
        if c.nsid != 1 {
            return (0, 0x0b, 0);
        }
        match c.opcode {
            spec::nvm::FLUSH => (0, 0, 0),
            spec::nvm::READ | spec::nvm::WRITE => {
                let lba = u64::from(c.cdw[0]) | (u64::from(c.cdw[1]) << 32);
                let n = (c.cdw[2] & 0xffff) as usize + 1;
                if lba as usize + n > self.disk.len() / self.lba_size {
                    return (0, 0x80, 0);
                }
                let len = n * self.lba_size;
                let start = lba as usize * self.lba_size;
                for (i, page) in self.prp_pages(c, len).into_iter().enumerate() {
                    let chunk = (len - i * PAGE).min(PAGE);
                    let at = start + i * PAGE;
                    // An unmapped page is what an IOMMU-blocked DMA looks
                    // like to the controller: Data Transfer Error.
                    if c.opcode == spec::nvm::WRITE {
                        let mut buf = alloc::vec![0u8; chunk];
                        if !self.rd(page, 0, &mut buf) {
                            return (0, 0x04, 0);
                        }
                        self.disk[at..at + chunk].copy_from_slice(&buf);
                    } else {
                        let data = self.disk[at..at + chunk].to_vec();
                        if !self.wr(page, 0, &data) {
                            return (0, 0x04, 0);
                        }
                    }
                }
                (0, 0, 0)
            }
            _ => (0, 1, 0),
        }
    }
}

pub struct SimRegs(pub Rc<RefCell<Sim>>);
pub struct SimDma(pub Rc<RefCell<Sim>>);

impl Registers for SimRegs {
    fn read32(&self, off: u64) -> Option<u32> {
        let s = self.0.borrow();
        Some(match off {
            0x00 => s.cap() as u32,
            0x04 => (s.cap() >> 32) as u32,
            0x08 => 0x0001_0400,
            0x14 => s.cc,
            0x1c => s.csts,
            0x24 => s.aqa,
            0x28 => s.asq as u32,
            0x2c => (s.asq >> 32) as u32,
            0x30 => s.acq as u32,
            0x34 => (s.acq >> 32) as u32,
            0x1000..0x2000 => 0,
            _ => return None,
        })
    }

    fn write32(&self, off: u64, v: u32) -> bool {
        let mut s = self.0.borrow_mut();
        let lo = |x: u64| (x & !0xffff_ffff) | u64::from(v);
        let hi = |x: u64| (x & 0xffff_ffff) | (u64::from(v) << 32);
        match off {
            0x14 => s.set_cc(v),
            0x24 => s.aqa = v,
            0x28 => s.asq = lo(s.asq),
            0x2c => s.asq = hi(s.asq),
            0x30 => s.acq = lo(s.acq),
            0x34 => s.acq = hi(s.acq),
            0x1000..0x2000 => return s.doorbell(off, v),
            _ => return false,
        }
        true
    }
}

impl DmaMemory for SimDma {
    fn alloc_page(&mut self) -> Option<u64> {
        let mut s = self.0.borrow_mut();
        let iova = s.next_iova;
        s.next_iova += PAGE as u64;
        s.mem.insert(iova, alloc::vec![0; PAGE]);
        Some(iova)
    }
    fn free_page(&mut self, iova: u64) {
        self.0.borrow_mut().mem.remove(&iova);
    }
    fn read_u64(&self, iova: u64, off: u64) -> Option<u64> {
        let mut b = [0u8; 8];
        self.0.borrow().rd(iova, off as usize, &mut b).then(|| u64::from_le_bytes(b))
    }
    fn write_u64(&self, iova: u64, off: u64, value: u64) -> bool {
        self.0.borrow_mut().wr(iova, off as usize, &value.to_le_bytes())
    }
    fn read_bytes(&self, iova: u64, off: u64, out: &mut [u8]) -> bool {
        self.0.borrow().rd(iova, off as usize, out)
    }
    fn write_bytes(&self, iova: u64, off: u64, data: &[u8]) -> bool {
        self.0.borrow_mut().wr(iova, off as usize, data)
    }
}

/// Routes MSI-X entry e to vector `base + e` on the requested CPU.
pub struct TestRouter {
    pub sim: Rc<RefCell<Sim>>,
    pub base: u8,
    pub entries: u16,
}

impl InterruptRouter for TestRouter {
    fn route(&mut self, entry: u16, cpu: usize) -> Option<u8> {
        if entry >= self.entries {
            return None;
        }
        let v = self.base + entry as u8;
        self.sim.borrow_mut().routes.insert(entry, (v, cpu));
        Some(v)
    }
    fn release(&mut self) {
        self.sim.borrow_mut().routes.clear();
    }
}

/// Fake monotonic clock: 1 us per reading.
fn clock() -> u64 {
    static T: AtomicU64 = AtomicU64::new(0);
    T.fetch_add(1_000, Ordering::Relaxed)
}

fn config(io_queues: u16) -> Config {
    Config { io_queues, queue_depth: 64, cpus: 4, now_ns: clock, command_timeout_ms: 20 }
}

type SimController = Controller<SimRegs, SimDma>;

fn bring_up(sim: &Rc<RefCell<Sim>>, io_queues: u16, vector_base: u8) -> SimController {
    let mut router = TestRouter { sim: sim.clone(), base: vector_base, entries: 8 };
    Controller::init(SimRegs(sim.clone()), SimDma(sim.clone()), &mut router, config(io_queues))
        .map_err(|(e, _, _)| e)
        .expect("controller init")
}

fn pattern(len: usize, seed: u8) -> Vec<u8> {
    (0..len).map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed)).collect()
}

#[test]
fn init_identifies_and_creates_queues() {
    let sim = Sim::new(4096, 512);
    sim.borrow_mut().max_queues = 3;
    let c = bring_up(&sim, 4, 0x40);
    let info = c.info();
    assert_eq!((info.identify.model.as_str(), info.identify.serial.as_str()), ("Popcorn Sim NVMe", "SIM00001"));
    assert_eq!(info.version, (1, 4, 0));
    assert_eq!(info.max_transfer, 16 * PAGE);
    assert_eq!(c.namespaces(), &[crate::NamespaceInfo { nsid: 1, blocks: 4096, lba_size: 512 }]);
    assert_eq!(c.queue_count(), 3, "asked for 4, controller grants 3");
    let stats = c.queue_stats();
    assert_eq!(
        stats.iter().map(|s| (s.qid, s.cpu, s.vector)).collect::<Vec<_>>(),
        [(1, 0, Some(0x41)), (2, 1, Some(0x42)), (3, 2, Some(0x43))]
    );
    // Admin traffic: identify x3 (controller, list, ns 1), set features, then CQ before SQ per queue.
    let log: Vec<u8> = sim.borrow().log.iter().map(|&(_, op)| op).collect();
    assert_eq!(log, [6, 6, 6, 9, 5, 1, 5, 1, 5, 1]);
}

#[test]
fn read_write_through_every_queue_with_prp_lists() {
    let sim = Sim::new(8192, 512);
    sim.borrow_mut().dstrd = 1; // 8-byte doorbell stride
    let c = bring_up(&sim, 4, 0x50);
    for (q, len) in [(0, 512), (1, PAGE), (2, 2 * PAGE), (3, 16 * PAGE), (0, 5 * PAGE + 1024)] {
        let data = pattern(len, q as u8 + 1);
        let lba = 64 * q as u64 + 7;
        c.write(q, 1, lba, &data).unwrap();
        let on_disk = sim.borrow().disk[lba as usize * 512..lba as usize * 512 + len].to_vec();
        assert_eq!(on_disk, data, "queue {q}, {len} bytes reached the medium");
        let mut back = alloc::vec![0u8; len];
        c.read(q, 1, lba, &mut back).unwrap();
        assert_eq!(back, data);
    }
    c.flush(2, 1).unwrap();
    let stats = c.queue_stats();
    assert_eq!(stats[0].submitted, 4);
    assert!(stats.iter().all(|s| s.completed == s.submitted));
    assert!(stats.iter().all(|s| s.interrupts == s.completed && s.last_cpu == Some(s.cpu)), "{stats:?}");
}

#[test]
fn phase_tags_survive_many_wraps() {
    let sim = Sim::new(1024, 4096);
    sim.borrow_mut().mqes = 4; // depth 4: wrap every 4 commands
    let c = bring_up(&sim, 1, 0x60);
    assert_eq!(c.info().queue_depth, 4);
    for i in 0..50u64 {
        let data = pattern(PAGE, i as u8);
        c.write(0, 1, i, &data).unwrap();
        let mut back = alloc::vec![0u8; PAGE];
        c.read(0, 1, i, &mut back).unwrap();
        assert_eq!(back, data, "round trip {i}");
    }
    assert_eq!(c.queue_stats()[0].completed, 100);
}

#[test]
fn errors_are_reported() {
    let sim = Sim::new(256, 512);
    sim.borrow_mut().mdts = 1; // 2 x 4 KiB max transfer
    let c = bring_up(&sim, 2, 0x70);
    assert_eq!(c.info().max_transfer, 2 * PAGE);
    let mut buf = alloc::vec![0u8; 3 * PAGE];
    assert_eq!(c.read(0, 1, 0, &mut buf), Err(NvmeError::BadLength), "beyond MDTS");
    assert_eq!(c.read(0, 1, 0, &mut buf[..100]), Err(NvmeError::BadLength), "not whole blocks");
    assert_eq!(c.read(0, 2, 0, &mut buf[..512]), Err(NvmeError::BadNamespace));
    assert_eq!(c.read(9, 1, 0, &mut buf[..512]), Err(NvmeError::NoQueue));
    let e = c.read(0, 1, 255, &mut buf[..1024]).unwrap_err();
    assert_eq!(e, NvmeError::Status { sct: 0, sc: 0x80 });
    assert_eq!(e.describe(), "LBA out of range");
    // DMA to an address the driver never mapped fails at the controller.
    assert_eq!(c.probe_dma(0, 1, 0x10_0000), Err(NvmeError::Status { sct: 0, sc: 0x04 }));
    assert_eq!(c.probe_dma(0, 1, 0x10_0001), Err(NvmeError::BadLength));
    // The queue keeps working after an error completion.
    c.write(1, 1, 3, &pattern(512, 9)).unwrap();
    // A hung controller times out instead of spinning forever.
    sim.borrow_mut().hang = true;
    assert_eq!(c.flush(0, 1), Err(NvmeError::Timeout("command completion")));
}

#[test]
fn shutdown_deletes_queues_and_returns_every_page() {
    let sim = Sim::new(256, 512);
    let c = bring_up(&sim, 2, 0x78);
    assert!(sim.borrow().pages_in_use() > 0);
    let (_regs, _dma, r) = c.shutdown();
    r.unwrap();
    let s = sim.borrow();
    assert_eq!(s.pages_in_use(), 0, "all DMA pages freed");
    assert_eq!(s.csts & spec::CSTS_RDY, 0, "disabled");
    let tail: Vec<u8> = s.log.iter().rev().take(4).map(|&(_, op)| op).collect();
    assert_eq!(tail, [4, 0, 4, 0], "SQ deleted before its CQ, queues in reverse order");
}

#[test]
fn failed_init_disables_and_frees_everything() {
    let sim = Sim::new(256, 512);
    sim.borrow_mut().hang = true;
    let mut router = TestRouter { sim: sim.clone(), base: 0x7e, entries: 2 };
    let Err((e, _, _)) = Controller::init(SimRegs(sim.clone()), SimDma(sim.clone()), &mut router, config(1)) else {
        panic!("init succeeded against a hung controller")
    };
    assert_eq!(e, NvmeError::Timeout("command completion"));
    assert_eq!(sim.borrow().pages_in_use(), 0, "pages returned on failure");
    assert_eq!(sim.borrow().csts & spec::CSTS_RDY, 0, "controller disabled again");
    assert!(sim.borrow().routes.is_empty(), "interrupt routes released");
}

/// A region of `pages` contiguous sim pages plus its PRP table page.
fn region(dma: &mut SimDma, pages: u64) -> crate::DirectRegion {
    let first = dma.alloc_page().unwrap();
    for i in 1..pages {
        assert_eq!(dma.alloc_page(), Some(first + i * PAGE as u64), "sim IOVAs are contiguous");
    }
    let table = dma.alloc_page().unwrap();
    let r = crate::DirectRegion::new(first, pages, table).unwrap();
    for i in 0..pages {
        assert!(dma.write_u64(table, i * 8, r.table_entry(i)));
    }
    r
}

#[test]
fn direct_batches_are_zero_copy_with_one_doorbell_per_batch() {
    use crate::{DirectIo, DirectOp};
    let sim = Sim::new(8192, 512);
    sim.borrow_mut().mqes = 8; // depth 8: batches of at most 7
    let c = bring_up(&sim, 1, 0x30);
    let mut dma = SimDma(sim.clone());
    let r = region(&mut dma, 32);
    // Fill the region directly (as Ring 3 would through its mapping).
    let data = pattern(32 * PAGE, 3);
    for (i, chunk) in data.chunks(PAGE).enumerate() {
        assert!(dma.write_bytes(r.table_entry(i as u64), 0, chunk));
    }
    // 10 writes of mixed sizes (1, 2 and 3+ pages: PRP1 only, PRP2, table).
    let sizes = [1u64, 2, 3, 4, 1, 16, 1, 2, 1, 1];
    let mut ios = Vec::new();
    let (mut off, mut lba) = (0u64, 100u64);
    for &n in &sizes {
        ios.push(DirectIo { op: DirectOp::Write, lba, offset: off * PAGE as u64, bytes: n * PAGE as u64 });
        off += n;
        lba += n * 8;
    }
    ios.push(DirectIo { op: DirectOp::Flush, lba: 0, offset: 0, bytes: 0 });
    let before = c.queue_stats()[0].submitted;
    let res = c.submit_direct(0, 1, &r, &ios).unwrap();
    assert!(res.iter().all(Result::is_ok), "{res:?}");
    assert_eq!(c.queue_stats()[0].submitted - before, 11, "two batches (7 + 4), every command sent");
    let disk = sim.borrow().disk[100 * 512..100 * 512 + 32 * PAGE].to_vec();
    assert_eq!(disk, data, "every page reached the medium straight from the region");

    // Read it back into a cleared region, as one batch; invalid entries fail alone.
    for i in 0..32 {
        assert!(dma.write_bytes(r.table_entry(i), 0, &[0; PAGE]));
    }
    let reads = [
        DirectIo { op: DirectOp::Read, lba: 100, offset: 0, bytes: 16 * PAGE as u64 },
        DirectIo { op: DirectOp::Read, lba: 100, offset: 0, bytes: 17 * PAGE as u64 }, // beyond transfer limit
        DirectIo { op: DirectOp::Read, lba: 100 + 128, offset: 16 * PAGE as u64, bytes: 16 * PAGE as u64 },
        DirectIo { op: DirectOp::Read, lba: 0, offset: 31 * PAGE as u64, bytes: 2 * PAGE as u64 }, // past the region
        DirectIo { op: DirectOp::Read, lba: 0, offset: 100, bytes: 512 },                          // unaligned
        DirectIo { op: DirectOp::Read, lba: 8191, offset: 0, bytes: 1024 },                        // past the namespace
        DirectIo { op: DirectOp::Read, lba: 0, offset: 0, bytes: 100 },                            // partial block
    ];
    let res = c.submit_direct(0, 1, &r, &reads).unwrap();
    assert_eq!(
        res,
        [
            Ok(()),
            Err(NvmeError::BadLength),
            Ok(()),
            Err(NvmeError::BadLength),
            Err(NvmeError::BadLength),
            Err(NvmeError::Status { sct: 0, sc: 0x80 }),
            Err(NvmeError::BadLength)
        ]
    );
    let mut back = alloc::vec![0u8; 32 * PAGE];
    for (i, chunk) in back.chunks_mut(PAGE).enumerate() {
        assert!(dma.read_bytes(r.table_entry(i as u64), 0, chunk));
    }
    assert_eq!(back, data, "read straight into the region");
    assert_eq!(c.submit_direct(0, 2, &r, &reads[..1]).unwrap(), [Err(NvmeError::BadNamespace)]);
    assert_eq!(c.submit_direct(5, 1, &r, &reads[..1]), Err(NvmeError::NoQueue));
    // Device errors come back per command; the queue keeps working.
    sim.borrow_mut().mem.remove(&r.table_entry(5));
    let res = c.submit_direct(0, 1, &r, &reads[..1]).unwrap();
    assert_eq!(res, [Err(NvmeError::Status { sct: 0, sc: 0x04 })], "a page the device cannot reach");
    assert_eq!(c.submit_direct(0, 1, &r, &reads[2..3]).unwrap(), [Ok(())]);
}

#[test]
fn direct_regions_check_their_shape() {
    use crate::DirectRegion;
    assert!(DirectRegion::new(0x1000, 0, 0x2000).is_err());
    assert!(DirectRegion::new(0x1000, 513, 0x2000).is_err());
    assert!(DirectRegion::new(0x1001, 1, 0x2000).is_err());
    let r = DirectRegion::new(0x10_0000, 512, 0x20_0000).unwrap();
    assert_eq!(r.prps(0, 4096), Ok((0x10_0000, 0)));
    assert_eq!(r.prps(4096, 8192), Ok((0x10_1000, 0x10_2000)));
    assert_eq!(r.prps(4096, 3 * 4096), Ok((0x10_1000, 0x20_0010)), "list starts at entry 2 of the table");
    assert_eq!(
        r.prps(509 * 4096, 3 * 4096),
        Ok((0x10_0000 + 509 * 4096, 0x20_0000 + 510 * 8)),
        "ends at the last entry"
    );
    assert_eq!(r.prps(510 * 4096, 3 * 4096), Err(NvmeError::BadLength));
    assert_eq!(r.prps(0, 0), Err(NvmeError::BadLength));
    assert_eq!(r.prps(u64::MAX & !0xfff, 4096), Err(NvmeError::BadLength));
}
