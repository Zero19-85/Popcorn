//! External interrupt routing (vectors 32..=255).
//!
//! Vector map:
//!
//! | vector      | owner  | use                                        |
//! |-------------|--------|--------------------------------------------|
//! | 0x00..0x1F  | CPU    | exceptions (`trap`)                        |
//! | 0x30        | frame  | LAPIC timer -> per-CPU tick + kernel hook  |
//! | 0x40..0xEF  | kernel | allocated device/MSI/MSI-X/IPI vectors     |
//! | 0x80        | frame  | `int $0x80` (i386 system calls; never      |
//! |             |        | allocated, DPL-3 gate)                     |
//! | 0xF0        | frame  | TLB shootdown IPI                          |
//! | 0xF1        | frame  | wake-up IPI (cross-CPU calls)              |
//! | 0xFE        | frame  | LAPIC error                                |
//! | 0xFF        | frame  | spurious (no EOI)                          |
//!
//! Handlers are plain safe functions; they run with interrupts disabled on
//! the interrupted stack. The frame sends the EOI after the handler returns.

use core::sync::atomic::{AtomicPtr, AtomicU64, Ordering};

use crate::{apic, smp};

/// LAPIC timer.
pub const TIMER_VECTOR: u8 = 0x30;
/// First allocatable vector.
pub const FIRST_DYNAMIC: u8 = 0x40;
/// Last allocatable vector.
pub const LAST_DYNAMIC: u8 = 0xEF;
/// `int $0x80`: the i386 system-call gate (Linux's `IA32_SYSCALL_VECTOR`),
/// inside the dynamic range but never allocated, so no device or IPI can
/// raise what Ring 3 raises with `int $0x80`.
pub const SYSCALL_VECTOR: u8 = 0x80;

/// Whether `v` can be allocated.
const fn allocatable(v: u8) -> bool {
    v >= FIRST_DYNAMIC && v <= LAST_DYNAMIC && v != SYSCALL_VECTOR
}
pub(crate) const SHOOTDOWN_VECTOR: u8 = 0xF0;
pub(crate) const WAKE_VECTOR: u8 = 0xF1;
pub(crate) const ERROR_VECTOR: u8 = 0xFE;
pub(crate) const SPURIOUS_VECTOR: u8 = 0xFF;

/// A device / IPI interrupt handler: receives the vector and the index of
/// the CPU it runs on.
pub type IrqHandler = fn(vector: u8, cpu: usize);
/// LAPIC timer hook: CPU index and that CPU's tick count.
pub type TickHandler = fn(cpu: usize, ticks: u64);

static HANDLERS: [AtomicPtr<()>; 256] = [const { AtomicPtr::new(core::ptr::null_mut()) }; 256];
static TICK: AtomicPtr<()> = AtomicPtr::new(core::ptr::null_mut());
static UNHANDLED: AtomicU64 = AtomicU64::new(0);
static SPURIOUS: AtomicU64 = AtomicU64::new(0);
static APIC_ERRORS: AtomicU64 = AtomicU64::new(0);
static LAST_APIC_ERROR: AtomicU64 = AtomicU64::new(0);

fn load_fn<F: Copy>(slot: &AtomicPtr<()>) -> Option<F> {
    let p = slot.load(Ordering::Acquire);
    if p.is_null() {
        return None;
    }
    const { assert!(size_of::<F>() == size_of::<*mut ()>()) };
    // SAFETY: only `F` function pointers of the slot's type are ever stored
    // (see `alloc_vector` / `set_tick_handler`); same size as `*mut ()`.
    Some(unsafe { core::mem::transmute_copy::<*mut (), F>(&p) })
}

/// Allocate a free vector in `FIRST_DYNAMIC..=LAST_DYNAMIC` routed to
/// `handler`. Only allocated vectors can be targeted by MSI/MSI-X or
/// [`apic::send_ipi`], so devices can never raise exception or frame vectors.
pub fn alloc_vector(handler: IrqHandler) -> Option<u8> {
    (FIRST_DYNAMIC..=LAST_DYNAMIC).filter(|&v| allocatable(v)).find(|&v| {
        HANDLERS[usize::from(v)]
            .compare_exchange(core::ptr::null_mut(), handler as *mut (), Ordering::AcqRel, Ordering::Relaxed)
            .is_ok()
    })
}

/// Release a vector (its handler stops being called).
pub fn free_vector(vector: u8) -> bool {
    allocatable(vector) && !HANDLERS[usize::from(vector)].swap(core::ptr::null_mut(), Ordering::AcqRel).is_null()
}

/// Whether `vector` is an allocated dynamic vector.
pub fn is_allocated(vector: u8) -> bool {
    allocatable(vector) && !HANDLERS[usize::from(vector)].load(Ordering::Acquire).is_null()
}

/// Install the timer hook (replacing any previous one).
pub fn set_tick_handler(handler: TickHandler) {
    TICK.store(handler as *mut (), Ordering::Release);
}

/// Interrupt statistics.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IrqStats {
    /// Vectors that arrived with no handler.
    pub unhandled: u64,
    /// Spurious interrupts.
    pub spurious: u64,
    /// LAPIC error interrupts.
    pub apic_errors: u64,
    /// Last LAPIC error status.
    pub last_apic_error: u64,
}

/// Interrupt statistics (all CPUs).
pub fn stats() -> IrqStats {
    IrqStats {
        unhandled: UNHANDLED.load(Ordering::Relaxed),
        spurious: SPURIOUS.load(Ordering::Relaxed),
        apic_errors: APIC_ERRORS.load(Ordering::Relaxed),
        last_apic_error: LAST_APIC_ERROR.load(Ordering::Relaxed),
    }
}

/// Called from `trap::dispatch` for every vector >= 32.
pub(crate) fn dispatch(vector: u8) {
    if crate::power::stopping() {
        crate::power::stop_this_cpu(); // the machine is going down
    }
    smp::count_interrupt();
    let cpu = smp::cpu_index();
    match vector {
        SPURIOUS_VECTOR => {
            SPURIOUS.fetch_add(1, Ordering::Relaxed);
            return; // no EOI for spurious interrupts
        }
        SHOOTDOWN_VECTOR => smp::service_shootdown(),
        WAKE_VECTOR => {}
        ERROR_VECTOR => {
            APIC_ERRORS.fetch_add(1, Ordering::Relaxed);
            LAST_APIC_ERROR.store(u64::from(apic::take_error()), Ordering::Relaxed);
        }
        TIMER_VECTOR => {
            let ticks = smp::count_tick();
            if let Some(f) = load_fn::<TickHandler>(&TICK) {
                f(cpu, ticks);
            }
        }
        _ => match load_fn::<IrqHandler>(&HANDLERS[usize::from(vector)]) {
            Some(f) => f(vector, cpu),
            None => {
                UNHANDLED.fetch_add(1, Ordering::Relaxed);
            }
        },
    }
    apic::eoi();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_syscall_vector_is_never_allocatable() {
        assert!(!allocatable(SYSCALL_VECTOR));
        assert!(allocatable(FIRST_DYNAMIC) && allocatable(LAST_DYNAMIC) && allocatable(0x7f) && allocatable(0x81));
        assert!(!allocatable(TIMER_VECTOR) && !allocatable(SHOOTDOWN_VECTOR) && !allocatable(0x3f));
        fn h(_: u8, _: usize) {}
        let mut got = Vec::new();
        while let Some(v) = alloc_vector(h) {
            got.push(v);
        }
        assert_eq!(got.len(), usize::from(LAST_DYNAMIC - FIRST_DYNAMIC));
        assert!(!got.contains(&SYSCALL_VECTOR) && !is_allocated(SYSCALL_VECTOR) && !free_vector(SYSCALL_VECTOR));
        for v in got {
            assert!(free_vector(v));
        }
    }
}
