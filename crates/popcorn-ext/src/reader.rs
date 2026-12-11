//! A bounds-checked reader over a module binary (LEB128 as the Wasm spec
//! requires: at most `ceil(N / 7)` bytes, unused high bits of the last byte
//! zero, or a sign extension for signed values).

use alloc::string::String;

use crate::{LoadError, ValType};

pub(crate) struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
    /// Offset of `bytes[0]` in the whole module (for error positions).
    base: usize,
}

pub(crate) fn malformed(at: usize, what: &'static str) -> LoadError {
    LoadError::Malformed { at, what }
}

impl<'a> Reader<'a> {
    pub fn new(bytes: &'a [u8], base: usize) -> Self {
        Self { bytes, pos: 0, base }
    }

    /// Absolute offset of the next byte.
    pub fn at(&self) -> usize {
        self.base + self.pos
    }

    pub fn is_empty(&self) -> bool {
        self.pos >= self.bytes.len()
    }

    pub fn remaining(&self) -> usize {
        self.bytes.len() - self.pos
    }

    pub fn peek(&self) -> Result<u8, LoadError> {
        self.bytes.get(self.pos).copied().ok_or(malformed(self.at(), "unexpected end"))
    }

    pub fn byte(&mut self) -> Result<u8, LoadError> {
        let b = *self.bytes.get(self.pos).ok_or(malformed(self.at(), "unexpected end"))?;
        self.pos += 1;
        Ok(b)
    }

    pub fn bytes(&mut self, n: usize) -> Result<&'a [u8], LoadError> {
        if n > self.remaining() {
            return Err(malformed(self.at(), "unexpected end"));
        }
        let s = &self.bytes[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }

    /// A sub-reader over the next `n` bytes.
    pub fn sub(&mut self, n: usize) -> Result<Reader<'a>, LoadError> {
        let base = self.at();
        let b = self.bytes(n)?;
        Ok(Reader::new(b, base))
    }

    fn uleb(&mut self, bits: u32) -> Result<u64, LoadError> {
        let start = self.at();
        let mut result = 0u64;
        let mut shift = 0u32;
        loop {
            let b = self.byte()?;
            let payload = u64::from(b & 0x7f);
            if shift + 7 > bits {
                // Last permitted byte: no continuation, unused bits zero.
                let unused = bits - shift;
                if b & 0x80 != 0 || (unused < 7 && payload >> unused != 0) {
                    return Err(malformed(start, "integer representation too long"));
                }
            }
            result |= payload << shift;
            if b & 0x80 == 0 {
                return Ok(result);
            }
            shift += 7;
        }
    }

    fn sleb(&mut self, bits: u32) -> Result<i64, LoadError> {
        let start = self.at();
        let mut result = 0i64;
        let mut shift = 0u32;
        loop {
            let b = self.byte()?;
            let payload = i64::from(b & 0x7f);
            if shift + 7 > bits {
                // Last permitted byte: no continuation; the unused bits must
                // all equal the sign bit.
                let used = bits - shift; // 1..=7 bits of payload are significant
                let sign_and_unused = (b & 0x7f) >> (used - 1);
                let all_ones = 0x7f >> (used - 1);
                if b & 0x80 != 0 || (sign_and_unused != 0 && sign_and_unused != all_ones) {
                    return Err(malformed(start, "integer representation too long"));
                }
            }
            result |= payload << shift;
            shift += 7;
            if b & 0x80 == 0 {
                if shift < 64 && b & 0x40 != 0 {
                    result |= -1i64 << shift;
                }
                return Ok(result);
            }
        }
    }

    pub fn u32(&mut self) -> Result<u32, LoadError> {
        self.uleb(32).map(|v| v as u32)
    }

    pub fn i32(&mut self) -> Result<i32, LoadError> {
        self.sleb(32).map(|v| v as i32)
    }

    pub fn i64(&mut self) -> Result<i64, LoadError> {
        self.sleb(64)
    }

    /// A signed 33-bit block type index.
    pub fn s33(&mut self) -> Result<i64, LoadError> {
        self.sleb(33)
    }

    /// A vector length, bounded by `max` (refused as a limit) and by the
    /// bytes left (each element takes at least one byte).
    pub fn len(&mut self, max: usize, what: &'static str) -> Result<usize, LoadError> {
        let at = self.at();
        let n = self.u32()? as usize;
        if n > max {
            return Err(LoadError::Limit(what));
        }
        if n > self.remaining() {
            return Err(malformed(at, "vector longer than its section"));
        }
        Ok(n)
    }

    pub fn name(&mut self) -> Result<String, LoadError> {
        let at = self.at();
        let n = self.u32()? as usize;
        let b = self.bytes(n)?;
        core::str::from_utf8(b).map(String::from).map_err(|_| malformed(at, "name is not UTF-8"))
    }

    pub fn valtype(&mut self) -> Result<ValType, LoadError> {
        let at = self.at();
        match self.byte()? {
            0x7f => Ok(ValType::I32),
            0x7e => Ok(ValType::I64),
            0x7d | 0x7c => Err(LoadError::Unsupported { at, what: "floating point" }),
            0x7b => Err(LoadError::Unsupported { at, what: "SIMD" }),
            0x70 | 0x6f => Err(LoadError::Unsupported { at, what: "reference types" }),
            _ => Err(malformed(at, "bad value type")),
        }
    }
}
