//! Canonical little-endian encoding with bounds-checked decoding (also
//! used by personalities for the opaque process and thread state they keep
//! in a checkpoint).

use alloc::string::String;
use alloc::vec::Vec;

use crate::image::{Section, SnapError};

/// Appends little-endian fields; lengths are `u32` prefixes.
#[derive(Debug, Default)]
pub struct Writer(pub Vec<u8>);

impl Writer {
    /// Append a byte.
    pub fn u8(&mut self, v: u8) {
        self.0.push(v);
    }
    /// Append a `u32`.
    pub fn u32(&mut self, v: u32) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }
    /// Append a `u64`.
    pub fn u64(&mut self, v: u64) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }
    /// Append an `i32`.
    pub fn i32(&mut self, v: i32) {
        self.u32(v as u32);
    }
    /// Append length-prefixed bytes.
    pub fn bytes(&mut self, b: &[u8]) {
        self.u32(b.len() as u32);
        self.0.extend_from_slice(b);
    }
    /// Append bytes as they are.
    pub fn fixed(&mut self, b: &[u8]) {
        self.0.extend_from_slice(b);
    }
    /// Append a length-prefixed string.
    pub fn str(&mut self, s: &str) {
        self.bytes(s.as_bytes());
    }
}

/// Reads what a [`Writer`] wrote; every read is bounds-checked and fails
/// with `SnapError::Malformed(section)`.
#[derive(Debug)]
pub struct Reader<'a> {
    b: &'a [u8],
    pos: usize,
    section: Section,
}

impl<'a> Reader<'a> {
    /// Read `b`; errors name `section`.
    pub fn new(b: &'a [u8], section: Section) -> Self {
        Self { b, pos: 0, section }
    }
    /// Name another section in errors from now on.
    pub fn section(&mut self, s: Section) {
        self.section = s;
    }
    fn bad(&self) -> SnapError {
        SnapError::Malformed(self.section)
    }
    /// The next `n` bytes.
    pub fn take(&mut self, n: usize) -> Result<&'a [u8], SnapError> {
        if n > self.b.len() - self.pos {
            return Err(self.bad());
        }
        let s = &self.b[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }
    /// A byte.
    pub fn u8(&mut self) -> Result<u8, SnapError> {
        Ok(self.take(1)?[0])
    }
    /// A `u32`.
    pub fn u32(&mut self) -> Result<u32, SnapError> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().expect("4")))
    }
    /// A `u64`.
    pub fn u64(&mut self) -> Result<u64, SnapError> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().expect("8")))
    }
    /// An `i32`.
    pub fn i32(&mut self) -> Result<i32, SnapError> {
        self.u32().map(|v| v as i32)
    }
    /// Length-prefixed bytes, at most `max`.
    pub fn bytes(&mut self, max: usize) -> Result<Vec<u8>, SnapError> {
        let n = self.u32()? as usize;
        if n > max {
            return Err(self.bad());
        }
        Ok(self.take(n)?.to_vec())
    }
    /// A length-prefixed UTF-8 string, at most `max` bytes.
    pub fn str(&mut self, max: usize) -> Result<String, SnapError> {
        let b = self.bytes(max)?;
        String::from_utf8(b).map_err(|_| self.bad())
    }
    /// `N` bytes.
    pub fn array<const N: usize>(&mut self) -> Result<[u8; N], SnapError> {
        Ok(self.take(N)?.try_into().expect("N"))
    }
    /// A count of items of at least `min_size` bytes each, bounded by what
    /// is left (so a forged count cannot make us allocate).
    pub fn count(&mut self, min_size: usize, max: usize) -> Result<usize, SnapError> {
        let n = self.u32()? as usize;
        if n > max || n.saturating_mul(min_size.max(1)) > self.b.len() - self.pos {
            return Err(self.bad());
        }
        Ok(n)
    }
    /// Everything was read.
    pub fn is_empty(&self) -> bool {
        self.pos == self.b.len()
    }
    /// Bytes read so far.
    pub fn pos(&self) -> usize {
        self.pos
    }
}
