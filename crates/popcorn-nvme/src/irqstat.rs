//! Per-vector interrupt accounting for NVMe completion interrupts.
//!
//! The frame calls an [`IrqHandler`](popcorn_frame::irq::IrqHandler) with the
//! vector and the CPU it runs on; [`handler`] records both, lock-free.

use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

static COUNT: [AtomicU64; 256] = [const { AtomicU64::new(0) }; 256];
static LAST_CPU: [AtomicUsize; 256] = [const { AtomicUsize::new(usize::MAX) }; 256];

/// Interrupt handler for NVMe MSI-X vectors.
pub fn handler(vector: u8, cpu: usize) {
    record(vector, cpu);
}

/// Count an interrupt on `vector` taken by `cpu`.
pub fn record(vector: u8, cpu: usize) {
    LAST_CPU[usize::from(vector)].store(cpu, Ordering::Relaxed);
    COUNT[usize::from(vector)].fetch_add(1, Ordering::Release);
}

/// Interrupts seen on `vector`.
pub fn count(vector: u8) -> u64 {
    COUNT[usize::from(vector)].load(Ordering::Acquire)
}

/// CPU that took the last interrupt on `vector`.
pub fn last_cpu(vector: u8) -> Option<usize> {
    let c = LAST_CPU[usize::from(vector)].load(Ordering::Relaxed);
    (c != usize::MAX).then_some(c)
}
