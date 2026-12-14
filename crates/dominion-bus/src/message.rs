//! Intent messages, encoded in place in shared memory.
//!
//! Wire format (64-bit words, little-endian bytes inside a word):
//!
//! | word(s)  | content                                                     |
//! |----------|-------------------------------------------------------------|
//! | 0        | `MAGIC << 32 \| field count`                                |
//! | 1        | schema fingerprint                                          |
//! | per field| tag `index << 56 \| type << 48 \| byte length`, then value  |
//!
//! Scalars take one value word (bool is 0 or 1); strings and bytes take
//! `ceil(len / 8)` words with zero padding. Fields appear in strictly
//! increasing schema order; every required field must be present.
//!
//! The sender builds a message with [`MessageWriter`] directly in its shared
//! arena; the bus [`validate`]s it there (reading every word exactly once
//! and hashing what it read), and the handler reads it there through a
//! [`MessageView`]. Nothing is copied. Because the sender can still write
//! the arena, the view's accessors re-check bounds and types on every read
//! and the delivery re-validates and compares the hash (tamper detection).

use core::sync::atomic::{AtomicU64, Ordering};

use crate::Fnv;
use crate::schema::{FieldType, Schema};

/// Header words before the first field.
pub const HEADER_WORDS: usize = 2;
/// "INT1".
pub const MAGIC: u64 = 0x494E_5431;

/// Message encoding/validation failures.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MessageError {
    /// The buffer cannot hold the message.
    BufferTooSmall,
    /// Bad magic or field count.
    BadHeader,
    /// The fingerprint names another schema (or version).
    WrongSchema,
    /// The message ends inside a field.
    Truncated,
    /// A tag names no field of the schema.
    UnknownField,
    /// Field `n` is out of schema order or repeated.
    OutOfOrder(usize),
    /// Field `n` has the wrong type.
    TypeMismatch(usize),
    /// Field `n` exceeds its byte limit.
    TooLong(usize),
    /// Field `n` is not valid UTF-8.
    BadUtf8(usize),
    /// Field `n` has non-zero padding or tag bits.
    BadPadding(usize),
    /// Field `n` is a bool other than 0/1.
    BadBool(usize),
    /// Required field `n` is missing.
    MissingField(usize),
    /// Words left over after the last field.
    TrailingWords,
    /// The writer was given a field name the schema does not have.
    NoSuchField,
}

impl MessageError {
    /// Stable code for audit records.
    pub fn code(self) -> u64 {
        match self {
            Self::BufferTooSmall => 1,
            Self::BadHeader => 2,
            Self::WrongSchema => 3,
            Self::Truncated => 4,
            Self::UnknownField => 5,
            Self::OutOfOrder(n) => 0x100 | n as u64,
            Self::TypeMismatch(n) => 0x200 | n as u64,
            Self::TooLong(n) => 0x300 | n as u64,
            Self::BadUtf8(n) => 0x400 | n as u64,
            Self::BadPadding(n) => 0x500 | n as u64,
            Self::BadBool(n) => 0x600 | n as u64,
            Self::MissingField(n) => 0x700 | n as u64,
            Self::TrailingWords => 6,
            Self::NoSuchField => 7,
        }
    }
}

fn tag(index: usize, ty: FieldType, len: usize) -> u64 {
    ((index as u64) << 56) | (ty.code() << 48) | len as u64
}

/// Streaming UTF-8 validator (rejects overlongs, surrogates, > U+10FFFF).
#[derive(Default)]
struct Utf8 {
    need: u8,
    lower: u8,
    upper: u8,
}

impl Utf8 {
    fn push(&mut self, b: u8) -> bool {
        if self.need == 0 {
            let (need, lower, upper) = match b {
                0x00..=0x7f => return true,
                0xc2..=0xdf => (1, 0x80, 0xbf),
                0xe0 => (2, 0xa0, 0xbf),
                0xe1..=0xec | 0xee..=0xef => (2, 0x80, 0xbf),
                0xed => (2, 0x80, 0x9f),
                0xf0 => (3, 0x90, 0xbf),
                0xf1..=0xf3 => (3, 0x80, 0xbf),
                0xf4 => (3, 0x80, 0x8f),
                _ => return false,
            };
            *self = Self { need, lower, upper };
            return true;
        }
        if b < self.lower || b > self.upper {
            return false;
        }
        self.need -= 1;
        self.lower = 0x80;
        self.upper = 0xbf;
        true
    }

    fn done(&self) -> bool {
        self.need == 0
    }
}

/// Result of a successful validation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Checked {
    /// Message length in words.
    pub words: usize,
    /// FNV-1a hash of exactly the words validated.
    pub hash: u64,
}

/// Validate the message occupying all of `msg` against `schema`. Every word
/// is loaded exactly once; the returned hash covers those values.
pub fn validate(schema: &Schema, msg: &[AtomicU64]) -> Result<Checked, MessageError> {
    let mut h = Fnv::new();
    let mut pos = 0;
    let mut next = |pos: &mut usize| -> Result<u64, MessageError> {
        let w = msg.get(*pos).ok_or(MessageError::Truncated)?.load(Ordering::Relaxed);
        *pos += 1;
        h.word(w);
        Ok(w)
    };
    let head = next(&mut pos)?;
    let count = (head & 0xffff_ffff) as usize;
    if head >> 32 != MAGIC || count > schema.fields().len() {
        return Err(MessageError::BadHeader);
    }
    if next(&mut pos)? != schema.fingerprint() {
        return Err(MessageError::WrongSchema);
    }
    let mut present = 0u32;
    let mut last: Option<usize> = None;
    for _ in 0..count {
        let t = next(&mut pos)?;
        let index = (t >> 56) as usize;
        let field = schema.fields().get(index).ok_or(MessageError::UnknownField)?;
        if last.is_some_and(|l| index <= l) {
            return Err(MessageError::OutOfOrder(index));
        }
        last = Some(index);
        present |= 1 << index;
        if (t >> 48) & 0xff != field.ty().code() {
            return Err(MessageError::TypeMismatch(index));
        }
        let len = (t & 0xffff_ffff_ffff) as usize;
        match field.ty() {
            FieldType::U64 | FieldType::I64 | FieldType::Bool => {
                if len != 0 {
                    return Err(MessageError::BadPadding(index));
                }
                let v = next(&mut pos)?;
                if field.ty() == FieldType::Bool && v > 1 {
                    return Err(MessageError::BadBool(index));
                }
            }
            FieldType::Str { max } | FieldType::Bytes { max } => {
                if len > usize::from(max) {
                    return Err(MessageError::TooLong(index));
                }
                let is_str = matches!(field.ty(), FieldType::Str { .. });
                let mut utf8 = Utf8::default();
                for k in 0..len.div_ceil(8) {
                    let w = next(&mut pos)?;
                    for (b, byte) in w.to_le_bytes().into_iter().enumerate() {
                        let i = k * 8 + b;
                        if i >= len {
                            if byte != 0 {
                                return Err(MessageError::BadPadding(index));
                            }
                        } else if is_str && !utf8.push(byte) {
                            return Err(MessageError::BadUtf8(index));
                        }
                    }
                }
                if is_str && !utf8.done() {
                    return Err(MessageError::BadUtf8(index));
                }
            }
        }
    }
    if let Some(missing) = schema.fields().iter().enumerate().find(|(i, f)| f.required() && present & (1 << i) == 0) {
        return Err(MessageError::MissingField(missing.0));
    }
    if pos != msg.len() {
        return Err(MessageError::TrailingWords);
    }
    Ok(Checked { words: pos, hash: h.finish() })
}

/// Builds a message in place.
#[derive(Debug)]
#[must_use = "call finish() to write the header"]
pub struct MessageWriter<'a> {
    schema: &'a Schema,
    out: &'a [AtomicU64],
    pos: usize,
    count: u64,
    last: Option<usize>,
    error: Option<MessageError>,
}

impl<'a> MessageWriter<'a> {
    /// Start a message for `schema` at the beginning of `out`.
    pub fn new(schema: &'a Schema, out: &'a [AtomicU64]) -> Self {
        Self { schema, out, pos: HEADER_WORDS, count: 0, last: None, error: None }
    }

    fn put(&mut self, w: u64) {
        match self.out.get(self.pos) {
            Some(slot) => slot.store(w, Ordering::Relaxed),
            None => self.error = self.error.or(Some(MessageError::BufferTooSmall)),
        }
        self.pos += 1;
    }

    fn begin(&mut self, name: &str, ty_ok: impl Fn(FieldType) -> bool) -> Option<(usize, FieldType)> {
        if self.error.is_some() {
            return None;
        }
        let Some(index) = self.schema.field_index(name) else {
            self.error = Some(MessageError::NoSuchField);
            return None;
        };
        let ty = self.schema.fields()[index].ty();
        if !ty_ok(ty) {
            self.error = Some(MessageError::TypeMismatch(index));
            return None;
        }
        if self.last.is_some_and(|l| index <= l) {
            self.error = Some(MessageError::OutOfOrder(index));
            return None;
        }
        self.last = Some(index);
        self.count += 1;
        Some((index, ty))
    }

    fn scalar(mut self, name: &str, ty: FieldType, v: u64) -> Self {
        if let Some((i, ty)) = self.begin(name, |t| t == ty) {
            self.put(tag(i, ty, 0));
            self.put(v);
        }
        self
    }

    /// Unsigned field.
    pub fn u64(self, name: &str, v: u64) -> Self {
        self.scalar(name, FieldType::U64, v)
    }

    /// Signed field.
    pub fn i64(self, name: &str, v: i64) -> Self {
        self.scalar(name, FieldType::I64, v as u64)
    }

    /// Boolean field.
    pub fn bool(self, name: &str, v: bool) -> Self {
        self.scalar(name, FieldType::Bool, u64::from(v))
    }

    fn blob(mut self, name: &str, is_str: bool, data: &[u8]) -> Self {
        let Some((i, ty)) = self
            .begin(name, |t| matches!((t, is_str), (FieldType::Str { .. }, true) | (FieldType::Bytes { .. }, false)))
        else {
            return self;
        };
        if data.len() > ty.limit().unwrap_or(0) {
            self.error = Some(MessageError::TooLong(i));
            return self;
        }
        self.put(tag(i, ty, data.len()));
        for chunk in data.chunks(8) {
            let mut b = [0u8; 8];
            b[..chunk.len()].copy_from_slice(chunk);
            self.put(u64::from_le_bytes(b));
        }
        self
    }

    /// String field.
    pub fn str(self, name: &str, v: &str) -> Self {
        self.blob(name, true, v.as_bytes())
    }

    /// Bytes field.
    pub fn bytes(self, name: &str, v: &[u8]) -> Self {
        self.blob(name, false, v)
    }

    /// Write the header; returns the message length in words. (Required
    /// fields are checked by [`validate`], i.e. by the bus.)
    pub fn finish(mut self) -> Result<usize, MessageError> {
        if let Some(e) = self.error {
            return Err(e);
        }
        let len = self.pos;
        self.pos = 0;
        self.put((MAGIC << 32) | self.count);
        self.put(self.schema.fingerprint());
        match self.error {
            Some(e) => Err(e),
            None => Ok(len),
        }
    }
}

/// Text or bytes inside a message, read in place.
#[derive(Clone, Copy, Debug)]
pub struct Blob<'a> {
    words: &'a [AtomicU64],
    len: usize,
}

impl<'a> Blob<'a> {
    /// Length in bytes.
    pub fn len(&self) -> usize {
        self.len
    }

    /// Whether empty.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Byte `i`.
    pub fn byte(&self, i: usize) -> Option<u8> {
        if i >= self.len {
            return None;
        }
        let w = self.words.get(i / 8)?.load(Ordering::Relaxed);
        Some(w.to_le_bytes()[i % 8])
    }

    /// The bytes, read one at a time from shared memory.
    pub fn iter(&self) -> impl Iterator<Item = u8> + 'a {
        let b = *self;
        (0..b.len).map_while(move |i| b.byte(i))
    }

    /// Compare with `other` without copying.
    pub fn eq_bytes(&self, other: &[u8]) -> bool {
        self.len == other.len() && self.iter().zip(other).all(|(a, b)| a == *b)
    }

    /// Copy into `out` (an explicit copy when the handler wants one).
    pub fn copy_to(&self, out: &mut [u8]) -> usize {
        let mut n = 0;
        for (dst, b) in out.iter_mut().zip(self.iter()) {
            *dst = b;
            n += 1;
        }
        n
    }

    /// Re-check UTF-8 (the sender could have changed the bytes after validation).
    pub fn is_utf8(&self) -> bool {
        let mut u = Utf8::default();
        self.iter().all(|b| u.push(b)) && u.done()
    }
}

/// A field value read from a message.
#[derive(Clone, Copy, Debug)]
pub enum Value<'a> {
    /// Unsigned.
    U64(u64),
    /// Signed.
    I64(i64),
    /// Boolean.
    Bool(bool),
    /// Text (validated UTF-8 when the bus accepted it).
    Str(Blob<'a>),
    /// Bytes.
    Bytes(Blob<'a>),
}

/// Read access to a message in place. Every accessor re-walks and re-checks
/// the encoding, so it is total even if the sender rewrites the arena.
#[derive(Clone, Copy, Debug)]
pub struct MessageView<'a> {
    schema: &'a Schema,
    words: &'a [AtomicU64],
}

impl<'a> MessageView<'a> {
    /// View `words` (one whole message) as a `schema` message.
    pub fn new(schema: &'a Schema, words: &'a [AtomicU64]) -> Self {
        Self { schema, words }
    }

    /// The schema.
    pub fn schema(&self) -> &'a Schema {
        self.schema
    }

    /// Message length in words.
    pub fn words(&self) -> usize {
        self.words.len()
    }

    /// The shared words the message occupies (where the sender wrote it).
    pub fn raw(&self) -> &'a [AtomicU64] {
        self.words
    }

    /// The value of field `name`, if present (and still well-formed).
    pub fn get(&self, name: &str) -> Option<Value<'a>> {
        let want = self.schema.field_index(name)?;
        let load = |i: usize| self.words.get(i).map(|w| w.load(Ordering::Relaxed));
        let count = (load(0)? & 0xffff_ffff) as usize;
        let mut pos = HEADER_WORDS;
        for _ in 0..count.min(self.schema.fields().len()) {
            let t = load(pos)?;
            let index = (t >> 56) as usize;
            let ty = self.schema.fields().get(index)?.ty();
            let len = ((t & 0xffff_ffff_ffff) as usize).min(ty.limit().unwrap_or(0));
            let value_words = if ty.limit().is_some() { len.div_ceil(8) } else { 1 };
            if index == want {
                let at = pos + 1;
                return match ty {
                    FieldType::U64 => load(at).map(Value::U64),
                    FieldType::I64 => load(at).map(|v| Value::I64(v as i64)),
                    FieldType::Bool => load(at).map(|v| Value::Bool(v != 0)),
                    FieldType::Str { .. } | FieldType::Bytes { .. } => {
                        let words = self.words.get(at..at + value_words)?;
                        let b = Blob { words, len };
                        Some(if matches!(ty, FieldType::Str { .. }) { Value::Str(b) } else { Value::Bytes(b) })
                    }
                };
            }
            pos += 1 + value_words;
        }
        None
    }

    /// Unsigned field.
    pub fn u64(&self, name: &str) -> Option<u64> {
        match self.get(name)? {
            Value::U64(v) => Some(v),
            _ => None,
        }
    }

    /// Signed field.
    pub fn i64(&self, name: &str) -> Option<i64> {
        match self.get(name)? {
            Value::I64(v) => Some(v),
            _ => None,
        }
    }

    /// Boolean field.
    pub fn bool(&self, name: &str) -> Option<bool> {
        match self.get(name)? {
            Value::Bool(v) => Some(v),
            _ => None,
        }
    }

    /// String field.
    pub fn str(&self, name: &str) -> Option<Blob<'a>> {
        match self.get(name)? {
            Value::Str(v) => Some(v),
            _ => None,
        }
    }

    /// Bytes field.
    pub fn bytes(&self, name: &str) -> Option<Blob<'a>> {
        match self.get(name)? {
            Value::Bytes(v) => Some(v),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema::FieldType::*;
    use dominion_ring::zeroed;

    fn open() -> Schema {
        Schema::new(
            "file.open",
            1,
            &[
                ("path", Str { max: 64 }, true),
                ("flags", U64, false),
                ("create", Bool, false),
                ("tag", Bytes { max: 4 }, false),
            ],
        )
        .unwrap()
    }

    #[test]
    fn write_validate_and_view_in_place() {
        let s = open();
        let mem = zeroed(64);
        let n = MessageWriter::new(&s, &mem)
            .str("path", "/etc/motd é")
            .u64("flags", 0x42)
            .bool("create", true)
            .finish()
            .unwrap();
        let c = validate(&s, &mem[..n]).unwrap();
        assert_eq!(c.words, n);
        let v = MessageView::new(&s, &mem[..n]);
        assert!(v.str("path").unwrap().eq_bytes("/etc/motd é".as_bytes()));
        assert!(v.str("path").unwrap().is_utf8());
        assert_eq!(v.u64("flags"), Some(0x42));
        assert_eq!(v.bool("create"), Some(true));
        assert!(v.bytes("tag").is_none(), "optional field absent");
        assert_eq!(v.u64("path"), None, "type-checked accessor");
        let mut buf = [0u8; 4];
        assert_eq!(v.str("path").unwrap().copy_to(&mut buf), 4);
        assert_eq!(&buf, b"/etc");
        // The hash commits to the exact bytes.
        mem[3].store(mem[3].load(Ordering::Relaxed) ^ 1, Ordering::Relaxed);
        assert_ne!(validate(&s, &mem[..n]).map(|c| c.hash), Ok(c.hash));
    }

    #[test]
    fn writer_enforces_the_schema() {
        let s = open();
        let mem = zeroed(64);
        assert_eq!(
            MessageWriter::new(&s, &mem).u64("flags", 1).finish(),
            Ok(4),
            "finish() leaves required fields to validate()"
        );
        assert_eq!(MessageWriter::new(&s, &mem).u64("path", 1).finish(), Err(MessageError::TypeMismatch(0)));
        assert_eq!(MessageWriter::new(&s, &mem).u64("nope", 1).finish(), Err(MessageError::NoSuchField));
        assert_eq!(
            MessageWriter::new(&s, &mem).u64("flags", 1).str("path", "x").finish(),
            Err(MessageError::OutOfOrder(0))
        );
        assert_eq!(MessageWriter::new(&s, &mem).bytes("tag", b"12345").finish(), Err(MessageError::TooLong(3)));
        assert_eq!(MessageWriter::new(&s, &mem[..3]).str("path", "/x").finish(), Err(MessageError::BufferTooSmall));
    }

    #[test]
    fn validator_rejects_malformed_messages() {
        let s = open();
        let mem = zeroed(64);
        let n = MessageWriter::new(&s, &mem).u64("flags", 1).finish().unwrap();
        assert_eq!(validate(&s, &mem[..n]), Err(MessageError::MissingField(0)));

        let n = MessageWriter::new(&s, &mem).str("path", "/a").finish().unwrap();
        let ok = validate(&s, &mem[..n]).unwrap();
        assert_eq!(validate(&s, &mem[..n + 1]), Err(MessageError::TrailingWords));
        assert_eq!(validate(&s, &mem[..n - 1]), Err(MessageError::Truncated));
        let other = Schema::new("file.open", 2, &[("path", Str { max: 64 }, true)]).unwrap();
        assert_eq!(validate(&other, &mem[..n]), Err(MessageError::WrongSchema));

        let poke = |i: usize, v: u64| mem[i].store(v, Ordering::Relaxed);
        let restore = |n| {
            let _ = MessageWriter::new(&s, &mem).str("path", "/a").finish();
            assert_eq!(validate(&s, &mem[..n]), Ok(ok));
        };
        poke(0, 0x1234 << 32 | 1);
        assert_eq!(validate(&s, &mem[..n]), Err(MessageError::BadHeader));
        restore(n);
        poke(2, tag(0, FieldType::U64, 0));
        assert_eq!(validate(&s, &mem[..n]), Err(MessageError::TypeMismatch(0)));
        restore(n);
        poke(2, tag(9, FieldType::U64, 0));
        assert_eq!(validate(&s, &mem[..n]), Err(MessageError::UnknownField));
        restore(n);
        poke(2, tag(0, Str { max: 64 }, 65));
        assert_eq!(validate(&s, &mem[..n]), Err(MessageError::TooLong(0)));
        restore(n);
        poke(3, u64::from_le_bytes([0xc0, 0x80, 0, 0, 0, 0, 0, 0]) & 0xffff); // overlong NUL, len 2
        assert_eq!(validate(&s, &mem[..n]), Err(MessageError::BadUtf8(0)));
        poke(3, u64::from_le_bytes([b'/', b'a', b'!', 0, 0, 0, 0, 0]));
        assert_eq!(validate(&s, &mem[..n]), Err(MessageError::BadPadding(0)));
        restore(n);

        let flags = Schema::new("x.y", 1, &[("a", Bool, true), ("b", U64, true)]).unwrap();
        let n = MessageWriter::new(&flags, &mem).bool("a", true).u64("b", 5).finish().unwrap();
        poke(3, 2);
        assert_eq!(validate(&flags, &mem[..n]), Err(MessageError::BadBool(0)));
        poke(3, 1);
        // Repeat field 0 where field 1 should be.
        poke(4, tag(0, Bool, 0));
        assert_eq!(validate(&flags, &mem[..n]), Err(MessageError::OutOfOrder(0)));
    }

    #[test]
    fn utf8_validator() {
        let check = |b: &[u8]| {
            let mut u = Utf8::default();
            b.iter().all(|&x| u.push(x)) && u.done()
        };
        for good in ["", "abc", "é", "€", "𝄞", "\u{10ffff}"] {
            assert!(check(good.as_bytes()), "{good:?}");
        }
        for bad in [
            &[0x80][..],
            &[0xc0, 0x80],
            &[0xe0, 0x80, 0x80],
            &[0xed, 0xa0, 0x80],
            &[0xf4, 0x90, 0x80, 0x80],
            &[0xe2, 0x82],
        ] {
            assert!(!check(bad), "{bad:x?}");
        }
    }
}
