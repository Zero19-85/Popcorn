//! Minimal synchronisation primitives for frame-owned statics.

use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, Ordering};

/// A value that is mutated exactly once (by whoever claims it first) and is
/// read-only afterwards.
pub(crate) struct InitOnce<T> {
    claimed: AtomicBool,
    ready: AtomicBool,
    value: UnsafeCell<T>,
}

// SAFETY: the only `&mut T` is created by the unique winner of the `claimed`
// swap, before `ready` is published with Release; shared `&T`s are handed out
// only after `ready` is observed with Acquire. So there is never a `&mut`
// aliasing a `&`, and `T: Sync` makes sharing the `&T` across CPUs sound.
unsafe impl<T: Sync> Sync for InitOnce<T> {}

impl<T> InitOnce<T> {
    pub(crate) const fn new(value: T) -> Self {
        Self { claimed: AtomicBool::new(false), ready: AtomicBool::new(false), value: UnsafeCell::new(value) }
    }

    /// Run `f` on the value if nobody has yet; returns the frozen value, or
    /// `None` if it was already claimed.
    pub(crate) fn init(&'static self, f: impl FnOnce(&mut T)) -> Option<&'static T> {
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
    #[allow(dead_code)]
    pub(crate) fn get(&'static self) -> Option<&'static T> {
        // SAFETY: `ready` implies the one-time mutation has finished.
        self.ready.load(Ordering::Acquire).then(|| unsafe { &*self.value.get() })
    }
}
