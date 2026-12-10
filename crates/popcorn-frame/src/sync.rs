//! Minimal, sound synchronisation primitives (usable from safe crates).

use core::cell::UnsafeCell;
use core::fmt;
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{AtomicBool, Ordering};

/// A value that is mutated exactly once (by whoever claims it first) and is
/// read-only afterwards. Never blocks.
pub struct InitOnce<T> {
    claimed: AtomicBool,
    ready: AtomicBool,
    value: UnsafeCell<T>,
}

// SAFETY: the only `&mut T` is created by the unique winner of the `claimed`
// swap, before `ready` is published with Release; shared `&T`s are handed out
// only after `ready` is observed with Acquire. So there is never a `&mut`
// aliasing a `&`. `T: Send` because the value may be initialised on one CPU
// and read on another; `T: Sync` because `&T` is shared.
unsafe impl<T: Send + Sync> Sync for InitOnce<T> {}

impl<T> InitOnce<T> {
    /// A slot holding `value` until initialised.
    pub const fn new(value: T) -> Self {
        Self { claimed: AtomicBool::new(false), ready: AtomicBool::new(false), value: UnsafeCell::new(value) }
    }

    /// Run `f` on the value if nobody has yet; returns the frozen value, or
    /// `None` if it was already claimed.
    pub fn init(&'static self, f: impl FnOnce(&mut T)) -> Option<&'static T> {
        if self.claimed.swap(true, Ordering::AcqRel) {
            return None;
        }
        // SAFETY: we won the claim, so this is the only mutable access ever, and
        // no shared reference exists yet (`ready` is false).
        f(unsafe { &mut *self.value.get() });
        self.ready.store(true, Ordering::Release);
        // SAFETY: initialised and never mutated again.
        Some(unsafe { &*self.value.get() })
    }

    /// The frozen value, once initialised.
    pub fn get(&'static self) -> Option<&'static T> {
        // SAFETY: `ready` implies the one-time mutation has finished.
        self.ready.load(Ordering::Acquire).then(|| unsafe { &*self.value.get() })
    }
}

impl<T> fmt::Debug for InitOnce<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InitOnce").field("ready", &self.ready.load(Ordering::Relaxed)).finish_non_exhaustive()
    }
}

/// Test-and-test-and-set spin lock. Interrupts are not touched: callers must
/// not take the same lock from a trap handler (none do in Phase 2.1).
pub struct SpinLock<T> {
    locked: AtomicBool,
    value: UnsafeCell<T>,
}

// SAFETY: the lock serialises all access to `value`, so sharing the lock only
// ever moves `T` between CPUs, never aliases it.
unsafe impl<T: Send> Sync for SpinLock<T> {}

impl<T> SpinLock<T> {
    /// An unlocked lock.
    pub const fn new(value: T) -> Self {
        Self { locked: AtomicBool::new(false), value: UnsafeCell::new(value) }
    }

    /// Acquire, spinning.
    pub fn lock(&self) -> SpinGuard<'_, T> {
        loop {
            if self.locked.compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed).is_ok() {
                return SpinGuard { lock: self };
            }
            while self.locked.load(Ordering::Relaxed) {
                core::hint::spin_loop();
            }
        }
    }
}

impl<T> fmt::Debug for SpinLock<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SpinLock").field("locked", &self.locked.load(Ordering::Relaxed)).finish_non_exhaustive()
    }
}

/// Exclusive access to a [`SpinLock`]'s value.
pub struct SpinGuard<'a, T> {
    lock: &'a SpinLock<T>,
}

impl<T> Deref for SpinGuard<'_, T> {
    type Target = T;
    fn deref(&self) -> &T {
        // SAFETY: the guard proves we hold the lock.
        unsafe { &*self.lock.value.get() }
    }
}

impl<T> DerefMut for SpinGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        // SAFETY: the guard proves we hold the lock exclusively.
        unsafe { &mut *self.lock.value.get() }
    }
}

impl<T> Drop for SpinGuard<'_, T> {
    fn drop(&mut self) {
        self.lock.locked.store(false, Ordering::Release);
    }
}

impl<T: fmt::Debug> fmt::Debug for SpinGuard<'_, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        (**self).fmt(f)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spinlock_serialises() {
        static COUNTER: SpinLock<u64> = SpinLock::new(0);
        let threads: std::vec::Vec<_> = (0..4)
            .map(|_| {
                std::thread::spawn(|| {
                    for _ in 0..10_000 {
                        *COUNTER.lock() += 1;
                    }
                })
            })
            .collect();
        for t in threads {
            t.join().unwrap();
        }
        assert_eq!(*COUNTER.lock(), 40_000);
    }

    #[test]
    fn init_once() {
        static ONCE: InitOnce<u32> = InitOnce::new(0);
        assert!(ONCE.get().is_none());
        assert_eq!(ONCE.init(|v| *v = 7), Some(&7));
        assert!(ONCE.init(|v| *v = 9).is_none());
        assert_eq!(ONCE.get(), Some(&7));
    }
}
