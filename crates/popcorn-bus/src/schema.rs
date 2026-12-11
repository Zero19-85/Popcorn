//! Intent schemas: a dotted name (`file.open`) plus typed, named fields.

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt;

/// Longest schema name.
pub const MAX_NAME: usize = 64;
/// Longest field or namespace segment name.
pub const MAX_IDENT: usize = 32;
/// Most fields in a schema.
pub const MAX_FIELDS: usize = 16;
/// Largest string/bytes field limit.
pub const MAX_BLOB: u16 = 4096;

/// Field types.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FieldType {
    /// Unsigned 64-bit integer.
    U64,
    /// Signed 64-bit integer.
    I64,
    /// Boolean.
    Bool,
    /// UTF-8 text of at most `max` bytes.
    Str {
        /// Byte limit (1..=4096).
        max: u16,
    },
    /// Raw bytes, at most `max`.
    Bytes {
        /// Byte limit (1..=4096).
        max: u16,
    },
}

impl FieldType {
    /// Wire type code.
    pub(crate) fn code(self) -> u64 {
        match self {
            Self::U64 => 1,
            Self::I64 => 2,
            Self::Bool => 3,
            Self::Str { .. } => 4,
            Self::Bytes { .. } => 5,
        }
    }

    /// Byte limit of a string/bytes field.
    pub(crate) fn limit(self) -> Option<usize> {
        match self {
            Self::Str { max } | Self::Bytes { max } => Some(usize::from(max)),
            _ => None,
        }
    }

    /// Largest encoded value, in words.
    pub(crate) fn max_value_words(self) -> usize {
        self.limit().map_or(1, |m| m.div_ceil(8))
    }
}

/// One field.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Field {
    name: String,
    ty: FieldType,
    required: bool,
}

impl Field {
    /// Name.
    pub fn name(&self) -> &str {
        &self.name
    }
    /// Type.
    pub fn ty(&self) -> FieldType {
        self.ty
    }
    /// Must be present in every message.
    pub fn required(&self) -> bool {
        self.required
    }
}

/// Schema definition errors.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SchemaError {
    /// The name is not `segment(.segment)+` of `[a-z][a-z0-9_]*`, at most 64 bytes.
    BadName,
    /// No fields, or more than [`MAX_FIELDS`].
    FieldCount,
    /// Field `n` has an invalid name.
    BadFieldName(usize),
    /// Field `n` repeats an earlier name.
    DuplicateField(usize),
    /// Field `n` has a string/bytes limit outside 1..=4096.
    BadLimit(usize),
}

/// A typed intent schema.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Schema {
    name: String,
    version: u16,
    fields: Vec<Field>,
}

/// `[a-z][a-z0-9_]*`, 1..=[`MAX_IDENT`] bytes.
pub fn valid_ident(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= MAX_IDENT
        && b[0].is_ascii_lowercase()
        && b.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_')
}

/// At least two dot-separated identifiers, at most [`MAX_NAME`] bytes.
pub fn valid_name(s: &str) -> bool {
    s.len() <= MAX_NAME && s.split('.').count() >= 2 && s.split('.').all(valid_ident)
}

impl Schema {
    /// Define a schema: `fields` are `(name, type, required)` in wire order.
    pub fn new(name: &str, version: u16, fields: &[(&str, FieldType, bool)]) -> Result<Self, SchemaError> {
        if !valid_name(name) {
            return Err(SchemaError::BadName);
        }
        if fields.is_empty() || fields.len() > MAX_FIELDS {
            return Err(SchemaError::FieldCount);
        }
        for (i, (n, ty, _)) in fields.iter().enumerate() {
            if !valid_ident(n) {
                return Err(SchemaError::BadFieldName(i));
            }
            if fields[..i].iter().any(|(m, _, _)| m == n) {
                return Err(SchemaError::DuplicateField(i));
            }
            if ty.limit().is_some_and(|m| m == 0 || m > usize::from(MAX_BLOB)) {
                return Err(SchemaError::BadLimit(i));
            }
        }
        Ok(Self {
            name: name.to_string(),
            version,
            fields: fields.iter().map(|&(n, ty, required)| Field { name: n.to_string(), ty, required }).collect(),
        })
    }

    /// Dotted name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Version.
    pub fn version(&self) -> u16 {
        self.version
    }

    /// Fields in wire order.
    pub fn fields(&self) -> &[Field] {
        &self.fields
    }

    /// Index of the field called `name`.
    pub fn field_index(&self, name: &str) -> Option<usize> {
        self.fields.iter().position(|f| f.name == name)
    }

    /// Whether the name lies inside namespace `prefix` ("" = root).
    pub fn in_namespace(&self, prefix: &str) -> bool {
        prefix.is_empty()
            || (self.name.len() > prefix.len() + 1
                && self.name.starts_with(prefix)
                && self.name.as_bytes()[prefix.len()] == b'.')
    }

    /// Largest valid message, in words.
    pub fn max_words(&self) -> usize {
        crate::message::HEADER_WORDS + self.fields.iter().map(|f| 1 + f.ty.max_value_words()).sum::<usize>()
    }

    /// Hash of the definition (name, version, field names and types);
    /// carried in every message so a mismatched schema is detected.
    pub fn fingerprint(&self) -> u64 {
        let mut h = crate::Fnv::new();
        h.bytes(self.name.as_bytes());
        h.word(u64::from(self.version));
        for f in &self.fields {
            h.bytes(f.name.as_bytes());
            h.word(f.ty.code() | (f.ty.limit().unwrap_or(0) as u64) << 8 | u64::from(f.required) << 32);
        }
        h.finish()
    }
}

impl fmt::Display for Schema {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} v{} {{", self.name, self.version)?;
        for (i, field) in self.fields.iter().enumerate() {
            let sep = if i == 0 { " " } else { ", " };
            let opt = if field.required { "" } else { "?" };
            write!(f, "{sep}{}{opt}: ", field.name)?;
            match field.ty {
                FieldType::U64 => f.write_str("u64")?,
                FieldType::I64 => f.write_str("i64")?,
                FieldType::Bool => f.write_str("bool")?,
                FieldType::Str { max } => write!(f, "str<{max}>")?,
                FieldType::Bytes { max } => write!(f, "bytes<{max}>")?,
            }
        }
        f.write_str(" }")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use FieldType::*;

    #[test]
    fn names_and_fields_are_validated() {
        let ok = Schema::new("file.open", 1, &[("path", Str { max: 256 }, true), ("flags", U64, false)]).unwrap();
        assert_eq!(std::format!("{ok}"), "file.open v1 { path: str<256>, flags?: u64 }");
        assert_eq!(ok.field_index("flags"), Some(1));
        for bad in ["file", "File.open", "file..open", ".file.open", "file.open.", "file.op-en", "1x.y", ""] {
            assert_eq!(Schema::new(bad, 1, &[("a", U64, true)]), Err(SchemaError::BadName), "{bad:?}");
        }
        let long = std::format!("a.{}", "b".repeat(63));
        assert_eq!(Schema::new(&long, 1, &[("a", U64, true)]), Err(SchemaError::BadName));
        assert_eq!(Schema::new("a.b", 1, &[]), Err(SchemaError::FieldCount));
        let many: std::vec::Vec<_> = (0..17).map(|_| ("x", U64, true)).collect();
        assert_eq!(Schema::new("a.b", 1, &many), Err(SchemaError::FieldCount));
        assert_eq!(Schema::new("a.b", 1, &[("x", U64, true), ("x", I64, true)]), Err(SchemaError::DuplicateField(1)));
        assert_eq!(Schema::new("a.b", 1, &[("Path", U64, true)]), Err(SchemaError::BadFieldName(0)));
        assert_eq!(Schema::new("a.b", 1, &[("p", Str { max: 0 }, true)]), Err(SchemaError::BadLimit(0)));
        assert_eq!(Schema::new("a.b", 1, &[("p", Bytes { max: 4097 }, true)]), Err(SchemaError::BadLimit(0)));
    }

    #[test]
    fn namespaces_and_fingerprints() {
        let s = Schema::new("window.focus", 1, &[("id", U64, true)]).unwrap();
        assert!(s.in_namespace("window") && s.in_namespace(""));
        assert!(!s.in_namespace("win") && !s.in_namespace("window.focus") && !s.in_namespace("file"));
        let v2 = Schema::new("window.focus", 2, &[("id", U64, true)]).unwrap();
        let other = Schema::new("window.focus", 1, &[("id", I64, true)]).unwrap();
        assert_ne!(s.fingerprint(), v2.fingerprint());
        assert_ne!(s.fingerprint(), other.fingerprint());
        assert_eq!(s.max_words(), crate::message::HEADER_WORDS + 2);
    }
}
