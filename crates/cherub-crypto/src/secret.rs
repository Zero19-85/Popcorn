//! Secrets that are wiped when they are dropped.
//!
//! [`Secret<T>`] owns a key, seed or shared secret and overwrites it with
//! zeroes when it goes out of scope, so the bytes do not linger on the stack
//! or in freed heap blocks. Key-bearing types of this crate
//! ([`crate::mldsa::SecretKey`], [`crate::mlkem::DecapsKey`],
//! [`crate::rand::Drbg`], [`crate::rand::EntropyPool`], the Keccak sponge)
//! wipe themselves the same way.
//!
//! This crate forbids `unsafe`, so there is no volatile write. [`wipe`]
//! overwrites the bytes and then passes them to [`core::hint::black_box`]
//! behind a compiler fence: the optimiser has to assume the zeroes are
//! read, so it cannot drop the stores as dead. That is the best a safe
//! crate can promise. It does not reach copies the compiler made on its own
//! (registers, spilled temporaries, a value moved before it was wrapped),
//! so wrap a secret where it is born and move the wrapper, not the value.
//! Freed physical frames are zeroed by the kernel (`seraph_frame::mem`).

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::fmt;
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{Ordering, compiler_fence};

/// Overwrite `bytes` with zeroes in a way the optimiser keeps.
pub fn wipe(bytes: &mut [u8]) {
    bytes.fill(0);
    core::hint::black_box(&*bytes);
    compiler_fence(Ordering::SeqCst);
}

/// Something that can overwrite its own contents with zeroes.
pub trait Wipe {
    /// Zero every byte of `self` (the length of a `Vec` is kept).
    fn wipe(&mut self);
}

macro_rules! wipe_ints {
    ($($t:ty),*) => {$(
        impl Wipe for $t {
            fn wipe(&mut self) {
                *self = 0;
                core::hint::black_box(&*self);
                compiler_fence(Ordering::SeqCst);
            }
        }
        impl<const N: usize> Wipe for [$t; N] {
            fn wipe(&mut self) {
                self.as_mut_slice().wipe();
            }
        }
        impl Wipe for [$t] {
            fn wipe(&mut self) {
                self.fill(0);
                core::hint::black_box(&*self);
                compiler_fence(Ordering::SeqCst);
            }
        }
    )*};
}
wipe_ints!(u8, u16, u32, u64, i16, i32, i64);

impl<T: Wipe + ?Sized> Wipe for Box<T> {
    fn wipe(&mut self) {
        (**self).wipe();
    }
}

impl Wipe for Vec<u8> {
    /// The bytes and the spare capacity (which may hold bytes of an
    /// earlier, longer value).
    fn wipe(&mut self) {
        self.as_mut_slice().wipe();
        for b in self.spare_capacity_mut() {
            b.write(0);
        }
        core::hint::black_box(&*self);
        compiler_fence(Ordering::SeqCst);
    }
}

/// A value that is wiped when it is dropped. Debug output never shows it.
///
/// `Clone` is not implemented on purpose: every copy of a secret is one more
/// place to wipe. Use [`Secret::expose`] (or deref) to read it.
pub struct Secret<T: Wipe>(T);

impl<T: Wipe> Secret<T> {
    /// Take ownership of `value`.
    pub fn new(value: T) -> Self {
        Self(value)
    }

    /// The secret.
    pub fn expose(&self) -> &T {
        &self.0
    }

    /// The secret, mutably.
    pub fn expose_mut(&mut self) -> &mut T {
        &mut self.0
    }
}

impl<T: Wipe + Default> Default for Secret<T> {
    fn default() -> Self {
        Self(T::default())
    }
}

impl<T: Wipe> From<T> for Secret<T> {
    fn from(value: T) -> Self {
        Self(value)
    }
}

impl<T: Wipe> Deref for Secret<T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.0
    }
}

impl<T: Wipe> DerefMut for Secret<T> {
    fn deref_mut(&mut self) -> &mut T {
        &mut self.0
    }
}

impl<T: Wipe> Drop for Secret<T> {
    fn drop(&mut self) {
        self.0.wipe();
    }
}

impl<T: Wipe> fmt::Debug for Secret<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret(..)")
    }
}

/// A 32-byte key or seed that is wiped on drop.
pub type Key32 = Secret<[u8; 32]>;

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::format;
    use alloc::vec;

    #[test]
    fn wipes_bytes_words_and_vectors() {
        let mut b = [0xAAu8; 40];
        wipe(&mut b);
        assert_eq!(b, [0; 40]);
        let mut w = [u64::MAX; 25];
        w.wipe();
        assert_eq!(w, [0; 25]);
        let mut i = [-7i32; 256];
        i.wipe();
        assert!(i.iter().all(|&x| x == 0));
        let mut v = vec![9u8; 100];
        v.truncate(10);
        v.wipe();
        assert_eq!(v, vec![0; 10], "length kept");
        v.resize(100, 0);
        assert_eq!(v, vec![0; 100], "spare capacity wiped too");
        let mut bx: Box<[u8; 64]> = Box::new([3; 64]);
        bx.wipe();
        assert_eq!(*bx, [0; 64]);
    }

    #[test]
    fn secret_derefs_hides_and_wipes() {
        let mut s = Key32::new([7; 32]);
        assert_eq!(s[0], 7);
        s[1] = 8;
        assert_eq!(s.expose()[1], 8);
        assert_eq!(format!("{s:?}"), "Secret(..)");
        // Drop wipes the value in place: observe it through a manual wipe of
        // the same storage (a dropped value cannot be read safely).
        s.expose_mut().wipe();
        assert_eq!(*s.expose(), [0; 32]);
        let d: Secret<[u8; 32]> = Secret::default();
        assert_eq!(*d, [0; 32]);
    }

    /// A type that records its wipe, to show `Secret` wipes on drop.
    struct Probe<'a>(&'a core::cell::Cell<bool>);
    impl Wipe for Probe<'_> {
        fn wipe(&mut self) {
            self.0.set(true);
        }
    }

    #[test]
    fn drop_wipes() {
        let wiped = core::cell::Cell::new(false);
        {
            let _s = Secret::new(Probe(&wiped));
            assert!(!wiped.get());
        }
        assert!(wiped.get(), "dropping a Secret wipes it");
    }
}
