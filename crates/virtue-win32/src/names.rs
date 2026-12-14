//! Symbol names, signature hints and NT paths: strict validation, so that
//! nothing a process supplies (or an exported bundle carries) can smuggle a
//! path, a user name or arbitrary bytes through a "name".

use alloc::string::String;
use alloc::vec::Vec;

/// Longest DLL name (`foo.dll`).
pub const MAX_DLL: usize = 64;
/// Longest symbol name (C++ mangled names included).
pub const MAX_SYMBOL: usize = 128;
/// Longest signature hint.
pub const MAX_HINT: usize = 128;
/// Longest NT path (UTF-16 code units).
pub const MAX_PATH: usize = 1024;

/// A DLL name in canonical form: lower case, `[a-z0-9_.-]`, ending in
/// `.dll` (added if missing), no path.
pub fn dll(raw: &str) -> Option<String> {
    let mut s = String::with_capacity(raw.len() + 4);
    for c in raw.chars() {
        let c = c.to_ascii_lowercase();
        if !(c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '_' | '.' | '-')) {
            return None;
        }
        s.push(c);
    }
    if !s.ends_with(".dll") {
        s.push_str(".dll");
    }
    let stem = &s[..s.len() - 4];
    let ok = !stem.is_empty() && s.len() <= MAX_DLL && !stem.starts_with('.') && !s.contains("..");
    ok.then_some(s)
}

/// A symbol name: `[A-Za-z0-9_@?$]` (exports and C++ mangling), or an
/// ordinal import `#N` (1..=65535).
pub fn symbol(raw: &str) -> Option<String> {
    if let Some(n) = raw.strip_prefix('#') {
        let v: u32 = n.parse().ok()?;
        return ((1..=65535).contains(&v) && !n.starts_with('0')).then(|| alloc::format!("#{v}"));
    }
    let ok = !raw.is_empty()
        && raw.len() <= MAX_SYMBOL
        && !raw.starts_with(|c: char| c.is_ascii_digit())
        && raw.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '@' | '?' | '$'));
    ok.then(|| String::from(raw))
}

/// A signature hint such as `u32(u32,ptr)`: `[A-Za-z0-9_ ,()*]`, at most
/// [`MAX_HINT`] bytes (empty allowed). No path separators, colons, quotes
/// or anything else that could carry an identifier out of a process.
pub fn hint(raw: &str) -> Option<String> {
    let ok = raw.len() <= MAX_HINT
        && raw.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | ' ' | ',' | '(' | ')' | '*'));
    ok.then(|| String::from(raw))
}

/// How many arguments a hint declares (`ret(a,b,c)` -> 3; `ret()` or no
/// parenthesised list -> 0).
pub fn hint_arity(h: &str) -> usize {
    let Some(open) = h.find('(') else { return 0 };
    let inner = h[open + 1..].trim_end_matches([')', ' ']);
    if inner.trim().is_empty() { 0 } else { inner.split(',').count() }
}

/// An NT object path as an AetherionFS path:
///
/// * `\??\Z:\a\b` (Wine's convention: drive Z is the root) -> `/a/b`;
/// * a relative name `a\b` -> `a/b` (resolved against the working
///   directory by the caller);
///
/// Anything else (other drives, devices, `\Device\...`, `..`, empty
/// components, NUL) is refused.
pub fn nt_path(units: &[u16]) -> Result<String, u32> {
    use crate::nt::status;
    if units.is_empty() || units.len() > MAX_PATH {
        return Err(status::OBJECT_NAME_INVALID);
    }
    let s = String::from_utf16(units).map_err(|_| status::OBJECT_NAME_INVALID)?;
    let (abs, rest) = if let Some(r) = s.strip_prefix("\\??\\") {
        let r = r.strip_prefix("Z:").or_else(|| r.strip_prefix("z:")).ok_or(status::OBJECT_PATH_NOT_FOUND)?;
        (true, r.strip_prefix('\\').ok_or(status::OBJECT_NAME_INVALID)?)
    } else if s.starts_with('\\') {
        return Err(status::OBJECT_PATH_NOT_FOUND);
    } else {
        (false, s.as_str())
    };
    let parts: Vec<&str> = rest.split('\\').collect();
    let mut out = String::new();
    if abs {
        out.push('/');
    }
    for (i, p) in parts.iter().enumerate() {
        let bad = p.is_empty() || *p == "." || *p == ".." || p.contains(['/', '\0', ':', '*', '?', '"', '<', '>', '|']);
        if bad {
            return Err(status::OBJECT_NAME_INVALID);
        }
        if i > 0 {
            out.push('/');
        }
        out.push_str(p);
    }
    Ok(out)
}
