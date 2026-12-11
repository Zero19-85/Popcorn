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
//! `GPU` is a *sleeping* mutex: its holder waits for device completions with
//! interrupts on (the MSI-X handler wakes it). It is taken only by Linux
//! jobs and deferred work (never under `LINUX` or any spinlock) and is never
//! nested with `STORAGE`.

use alloc::boxed::Box;
use core::sync::atomic::{AtomicU64, Ordering};

use popcorn_agent::sched::{self, Tid};
use popcorn_agent::sync::Mutex;
use popcorn_agent::{Object, with_registry};
use popcorn_cap::{CapId, Rights};
use popcorn_frame::pci::PciAddress;
use popcorn_frame::smp;
use popcorn_frame::sync::SpinLock;
use popcorn_gpu::hw::{self, PciGpu};
use popcorn_gpu::kms::Kms;
use popcorn_gpu::virtio_gpu::{self, Config};
use popcorn_gpu::{GpuError, Platform};

use crate::{ipc, kprintln, platform};

/// Object id of the boot GPU (`Object::Gpu`).
pub const BOOT_GPU: u64 = 1;
/// CPU that takes the completion interrupt.
const IRQ_CPU: usize = 0;

/// The driver the kernel runs.
pub type KGpu = PciGpu<KPlatform>;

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
    hw::attach(addr, frames, KPlatform, on_irq, IRQ_CPU, Config::default())
}

fn report(kms: &Kms<KGpu>) {
    let gpu = kms.device();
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

/// Find and attach the boot GPU; give `init` the capability to it.
pub fn init() {
    let Some(addr) = find() else {
        kprintln!("  gpu         no VirtIO-GPU");
        return;
    };
    let gpu = match attach(addr) {
        Ok(g) => g,
        Err(e) => {
            kprintln!("  gpu         {}: not attached: {}", addr, e);
            return;
        }
    };
    let kms = match Kms::try_new(gpu) {
        Ok(k) => k,
        Err((e, gpu)) => {
            gpu.detach();
            kprintln!("  gpu         {}: no display information: {}", addr, e);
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
