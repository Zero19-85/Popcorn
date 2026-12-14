//! Display: the first VirtIO-GPU, confined in its own IOMMU domain, behind
//! the device-agnostic KMS core ([`popcorn_gpu::kms::Kms`]).
//!
//! Boot ([`init`]) finds a modern VirtIO-GPU (1AF4:1050) through the ECAM
//! enumeration, refuses it unless an enforcing IOMMU guards it, attaches it
//! to a fresh DMA domain *before* bus mastering (`popcorn_gpu::hw::attach`)
//! and routes its control-queue completion to an MSI-X vector on CPU 0.
//! `init` holds the original `Object::Gpu` capability; the Linux
//! personality gets a delegated copy and hands each process an attenuated
//! one, which `/dev/dri/*` checks at open.
//!
//! Without a VirtIO-GPU (bare metal, or a GPU Popcorn has no driver for) the
//! firmware's framebuffer is the device: [`popcorn_gpu::gop::GopGpu`], a
//! `simpledrm`-style fallback with one fixed mode (the GOP resolution) whose
//! flushes blit the scanned-out dumb buffer onto the framebuffer. While a
//! client scans out, [`GOP_ACTIVE`] is set and the kernel console stops
//! drawing, byte by byte (serial and the console's grid keep everything):
//! turning a scanout on waits for a console draw in progress
//! ([`console::screen_taken`](crate::console::screen_taken)), turning the
//! last one off repaints the console. Self-test builds use the fallback only
//! in the `desktop` case, so the other cases keep their device set.
//!
//! `GPU` is a *sleeping* mutex: its holder waits for device completions with
//! interrupts on (the MSI-X handler wakes it). It is taken only by Linux
//! jobs and deferred work (never under `LINUX` or any spinlock) and is never
//! nested with `STORAGE`.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use popcorn_agent::sched::{self, Tid};
use popcorn_agent::sync::Mutex;
use popcorn_agent::{Object, with_registry};
use popcorn_cap::{CapId, Rights};
use popcorn_frame::pci::PciAddress;
use popcorn_frame::shm::SharedMemory;
use popcorn_frame::smp;
use popcorn_frame::sync::SpinLock;
use popcorn_gpu::gop::{GopGpu, GopMemory};
use popcorn_gpu::hw::{self, PciGpu};
use popcorn_gpu::kms::{GpuDevice, Kms, RenderQueue};
use popcorn_gpu::virtio_gpu::{self, Config};
use popcorn_gpu::{DeviceInfo, Display as GpuDisplay, Format, GpuError, Platform, Rect};

use crate::{ipc, kprintln, platform};

/// Object id of the boot GPU (`Object::Gpu`).
pub const BOOT_GPU: u64 = 1;
/// CPU that takes the completion interrupt.
const IRQ_CPU: usize = 0;

/// Set while a client scans out on the GOP fallback: the console stays off
/// the framebuffer.
pub static GOP_ACTIVE: AtomicBool = AtomicBool::new(false);

/// Dumb-buffer memory for the GOP fallback: ordinary shared memory.
#[derive(Debug, Default)]
pub struct KGopMemory;

impl GopMemory for KGopMemory {
    type Memory = SharedMemory;

    fn alloc(&mut self, pages: usize) -> Option<SharedMemory> {
        SharedMemory::new(pages).ok()
    }
}

/// The device the kernel runs: the VirtIO-GPU, or the GOP fallback.
// One per boot, in the `GPU` mutex: the size difference costs nothing.
#[allow(clippy::large_enum_variant)]
#[derive(Debug)]
pub enum KGpu {
    /// A VirtIO-GPU behind its own IOMMU domain.
    Virtio(PciGpu<KPlatform>),
    /// The firmware framebuffer (no DMA, no domain).
    Gop(GopGpu<KGopMemory>),
}

impl KGpu {
    /// The VirtIO-GPU, if that is the device.
    #[cfg_attr(not(feature = "selftest"), allow(dead_code))]
    pub fn virtio(&self) -> Option<&PciGpu<KPlatform>> {
        match self {
            Self::Virtio(g) => Some(g),
            Self::Gop(_) => None,
        }
    }

    /// The VirtIO-GPU, mutably.
    #[cfg_attr(not(feature = "selftest-gpu"), allow(dead_code))]
    pub fn virtio_mut(&mut self) -> Option<&mut PciGpu<KPlatform>> {
        match self {
            Self::Virtio(g) => Some(g),
            Self::Gop(_) => None,
        }
    }

    /// Pages the device's IOMMU domain maps (0 for the GOP fallback).
    #[cfg_attr(not(any(feature = "selftest-gpu", feature = "selftest-kv", feature = "selftest-win")), allow(dead_code))]
    pub fn mapped_pages(&self) -> usize {
        self.virtio().map_or(0, PciGpu::mapped_pages)
    }

    /// Release the device (VirtIO: reset, domain dropped).
    pub fn detach(self) {
        match self {
            Self::Virtio(g) => g.detach(),
            Self::Gop(_) => {
                if GOP_ACTIVE.swap(false, Ordering::SeqCst) {
                    crate::console::screen_released();
                }
            }
        }
    }
}

macro_rules! each {
    ($self:ident, $g:ident => $e:expr) => {
        match $self {
            KGpu::Virtio($g) => $e,
            KGpu::Gop($g) => $e,
        }
    };
}

impl GpuDevice for KGpu {
    type Memory = SharedMemory;

    fn info(&self) -> DeviceInfo {
        each!(self, g => g.info())
    }
    fn displays(&mut self) -> Result<Vec<GpuDisplay>, GpuError> {
        each!(self, g => g.displays())
    }
    fn alloc(&mut self, bytes: u64) -> Result<Vec<SharedMemory>, GpuError> {
        each!(self, g => GpuDevice::alloc(g, bytes))
    }
    fn create(&mut self, width: u32, height: u32, format: Format, memory: &[SharedMemory]) -> Result<u32, GpuError> {
        each!(self, g => GpuDevice::create(g, width, height, format, memory))
    }
    fn destroy(&mut self, resource: u32) -> Result<(), GpuError> {
        each!(self, g => GpuDevice::destroy(g, resource))
    }
    fn scanout(&mut self, scanout: u32, target: Option<(u32, Rect)>) -> Result<(), GpuError> {
        let was = GOP_ACTIVE.load(Ordering::SeqCst);
        let r = each!(self, g => GpuDevice::scanout(g, scanout, target));
        if matches!(self, KGpu::Gop(_)) {
            match (was, GOP_ACTIVE.load(Ordering::SeqCst)) {
                (_, true) => crate::console::screen_taken(),
                (true, false) => crate::console::screen_released(),
                (false, false) => {}
            }
        }
        r
    }
    fn flush(&mut self, resource: u32, rect: Rect, pitch: u32) -> Result<(), GpuError> {
        each!(self, g => GpuDevice::flush(g, resource, rect, pitch))
    }
    fn resources(&self) -> usize {
        each!(self, g => GpuDevice::resources(g))
    }
    fn render(&mut self) -> Option<&mut dyn RenderQueue> {
        each!(self, g => g.render())
    }
    fn map_window(&mut self, memory: &SharedMemory) -> Result<u64, GpuError> {
        each!(self, g => g.map_window(memory))
    }
    fn unmap_window(&mut self, window: u64, pages: usize) -> Result<(), GpuError> {
        each!(self, g => g.unmap_window(window, pages))
    }
    fn window_pages(&self) -> usize {
        each!(self, g => g.window_pages())
    }
}

/// The display device and `init`'s capability to it.
pub struct Display {
    /// The KMS core over the device (boxed: the mutex moves its value).
    pub kms: Option<Box<Kms<KGpu>>>,
    /// `init`'s original `Object::Gpu` capability.
    pub cap: Option<CapId>,
}

/// The boot GPU (sleeping mutex, see the module docs).
pub static GPU: Mutex<Display> = Mutex::new(Display { kms: None, cap: None });

/// Who waits for a completion now: (thread, CPU). One command is in flight
/// at a time (under `GPU`), so one slot is enough.
static WAITER: SpinLock<Option<(Tid, usize)>> = SpinLock::new(None);
/// Completion interrupts taken.
static IRQS: AtomicU64 = AtomicU64::new(0);

/// Completion interrupts taken since boot.
#[cfg_attr(not(feature = "selftest"), allow(dead_code))]
pub fn interrupts() -> u64 {
    IRQS.load(Ordering::Relaxed)
}

/// Time and sleeping for the driver: waits block in the scheduler until the
/// completion interrupt (or the deadline, checked by the tick).
#[derive(Debug, Default)]
pub struct KPlatform;

impl Platform for KPlatform {
    fn now_ns(&self) -> u64 {
        platform::now_ns()
    }

    fn wait(&mut self, ready: &mut dyn FnMut() -> bool, deadline_ns: u64) -> bool {
        loop {
            if ready() {
                return true;
            }
            if platform::now_ns() >= deadline_ns {
                return ready();
            }
            *WAITER.lock() = Some((sched::current(), smp::cpu_index()));
            // An interrupt between this check and `block` is not lost: the
            // wake-up makes `block` return at once (a home context is kicked).
            if ready() {
                *WAITER.lock() = None;
                return true;
            }
            sched::block(Some(deadline_ns));
            *WAITER.lock() = None;
        }
    }
}

/// MSI-X completion handler (interrupt context).
fn on_irq(_vector: u8, _cpu: usize) {
    IRQS.fetch_add(1, Ordering::Relaxed);
    let Some((tid, cpu)) = WAITER.lock().take() else { return };
    if tid == Tid(0) {
        if cpu != smp::cpu_index() {
            smp::kick(cpu);
        }
    } else {
        sched::wake(tid);
    }
}

/// The first modern VirtIO-GPU function.
pub fn find() -> Option<PciAddress> {
    platform::devices().iter().find(|d| hw::is_virtio_gpu(d.addr)).map(|d| d.addr)
}

/// Attach the GPU at `addr` (IOMMU domain, bus mastering, MSI-X, controlq).
pub fn attach(addr: PciAddress) -> Result<KGpu, GpuError> {
    let frames = popcorn_mm::frames().ok_or(GpuError::NoMemory)?;
    hw::attach(addr, frames, KPlatform, on_irq, IRQ_CPU, Config::default()).map(KGpu::Virtio)
}

fn report(kms: &Kms<KGpu>) {
    let Some(gpu) = kms.device().virtio() else {
        if let KGpu::Gop(g) = kms.device() {
            let (w, h) = g.size();
            kprintln!(
                "  gpu         GOP framebuffer {}x{} as simpledrm (/dev/dri/card0, one fixed mode, CPU blits)",
                w,
                h
            );
        }
        return;
    };
    let drv = gpu.driver_ref();
    let features = drv.features();
    kprintln!(
        "  gpu         {} virtio-gpu: IOMMU domain {}, bus mastering on, controlq MSI-X vector {:?}, {} scanout(s){}{}",
        gpu.addr(),
        gpu.domain(),
        drv.msix_vector(),
        drv.scanouts(),
        if features & virtio_gpu::F_EDID != 0 { ", EDID" } else { "" },
        if features & virtio_gpu::F_VIRGL != 0 { ", virgl" } else { "" },
    );
}

/// Whether this build falls back to the GOP framebuffer.
const GOP_FALLBACK: bool = cfg!(any(not(feature = "selftest"), feature = "selftest-desktop"));

/// The GOP fallback device, if the firmware left a framebuffer.
fn gop() -> Option<KGpu> {
    let fb = popcorn_frame::boot::info()?.framebuffer()?;
    Some(KGpu::Gop(GopGpu::new(fb, KGopMemory, Some(&GOP_ACTIVE))))
}

/// Find and attach the boot GPU (else the GOP fallback); give `init` the
/// capability to it.
pub fn init() {
    let virtio = match find() {
        None => {
            kprintln!("  gpu         no VirtIO-GPU");
            None
        }
        Some(addr) => match attach(addr) {
            Ok(g) => Some(g),
            Err(e) => {
                kprintln!("  gpu         {}: not attached: {}", addr, e);
                None
            }
        },
    };
    let Some(gpu) = virtio.or_else(|| if GOP_FALLBACK { gop() } else { None }) else { return };
    let addr = gpu.virtio().map(PciGpu::addr);
    let kms = match Kms::try_new(gpu) {
        Ok(k) => k,
        Err((e, gpu)) => {
            gpu.detach();
            match addr {
                Some(a) => kprintln!("  gpu         {}: no display information: {}", a, e),
                None => kprintln!("  gpu         GOP framebuffer: no display: {}", e),
            }
            return;
        }
    };
    report(&kms);
    let init = ipc::init_agent();
    let cap = with_registry(|r| r.grant_original(init, Object::Gpu(BOOT_GPU), Rights::ALL))
        .unwrap_or_else(|e| panic!("gpu cap: {e:?}"));
    let mut g = GPU.lock();
    g.kms = Some(Box::new(kms));
    g.cap = Some(cap);
}

/// `card0` as `/sys/class/drm` shows it: its PCI function (none for the
/// GOP framebuffer) and its connectors with their modes.
pub fn card() -> Option<popcorn_linux_abi::sysfs::GpuCard> {
    let g = GPU.lock();
    let kms = g.kms.as_ref()?;
    let pci = kms.device().virtio().map(|v| {
        let a = v.addr();
        (a.segment(), a.bus(), a.device(), a.function())
    });
    Some(popcorn_linux_abi::sysfs::GpuCard { pci, connectors: kms.outputs() })
}

/// `init`'s GPU capability, if a GPU is up.
pub fn cap() -> Option<CapId> {
    GPU.lock().cap
}

/// Take the GPU out of service: revoke every capability to it (and with
/// them `/dev/dri` access) and hand the device back.
#[cfg_attr(not(feature = "selftest"), allow(dead_code))]
pub fn take() -> Option<Box<Kms<KGpu>>> {
    let mut g = GPU.lock();
    let kms = g.kms.take()?;
    if let Some(cap) = g.cap.take() {
        let init = ipc::init_agent();
        let _ = with_registry(|r| {
            r.revoke(init, cap)?;
            r.delete(init, cap)
        });
    }
    Some(kms)
}
