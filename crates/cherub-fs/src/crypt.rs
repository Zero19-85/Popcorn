//! Encryption at rest ([`crate::format::FEATURE_ENCRYPTED`], issue #27c-2).
//!
//! * **Keys.** A random 32-byte volume key, chosen at format time, is the
//!   root of every key: the block cipher key, the block MAC key, the
//!   synthetic-tag (dedup) key, the superblock MAC key and the extended
//!   attribute key are BLAKE3 `derive_key` outputs of it under their own
//!   `aetherion-fs 2026-12 ...` labels. It never touches the disk in clear:
//!   every superblock carries a [`LockHeader`] holding it ChaCha20-wrapped
//!   under a key Argon2id derives from the passphrase, with a keyed BLAKE3
//!   MAC that binds the cost, salt, volume UUID and wrapped key together.
//! * **Blocks.** Every node and extent is encrypted as one ChaCha20 stream
//!   (block counter 0 at its first byte) under a *synthetic nonce*: its tag
//!   T = keyed BLAKE3 (tag key, plaintext) cut to 128 bits, the nonce T's
//!   first 96. Equal plaintexts give equal ciphertexts (which deduplication
//!   shows anyway, and only within the volume: the tag key is the volume's);
//!   different ones never share a nonce, whatever the allocator reuses.
//! * **Integrity.** The pointer to a block keeps T and the keyed BLAKE3 MAC
//!   of (block number, length, level, T, ciphertext), checked *before*
//!   decrypting; after decrypting, T is recomputed and compared. Parents
//!   hold their children's pointers, the superblock the roots, and the
//!   superblock is MAC'd: the Merkle tree authenticates everything.
//!
//! Not covered: replaying a whole older image of the volume (no monotonic
//! counter outside it) and an attacker who changes the code that unlocks it.

use cherub_crypto::argon2;
pub use cherub_crypto::argon2::Params;
use cherub_crypto::blake3::{self, Digest, Hasher};
pub use cherub_crypto::secret::Key32;
use cherub_crypto::secret::Wipe;
use cherub_crypto::{chacha20, ct_eq};

use crate::FsError;
use crate::format::{LockHeader, Ptr};

/// Largest Argon2id memory a lock header may ask for (256 MiB, in KiB):
/// beyond it the header is refused, not computed.
pub const MAX_M_KIB: u32 = 256 * 1024;
/// Most Argon2id passes a lock header may ask for.
pub const MAX_T: u32 = 10;
/// Most Argon2id lanes a lock header may ask for.
pub const MAX_P: u32 = 8;
/// The default cost of a new volume: 64 MiB, 3 passes, 1 lane.
pub const DEFAULT_PARAMS: Params = Params { m_kib: 64 * 1024, t: 3, p: 1 };
/// Longest passphrase.
pub const MAX_PASSPHRASE: usize = 1024;

/// A volume's keys, wiped when dropped.
pub(crate) struct Keys {
    cipher: Key32,
    mac: Key32,
    tag: Key32,
    sb: Key32,
    xattr: Key32,
}

impl Keys {
    /// Every key of the volume whose key is `vk`.
    pub fn new(vk: &[u8; 32]) -> Self {
        let k = |label| Key32::new(blake3::derive_key(label, vk));
        Self {
            cipher: k("aetherion-fs 2026-12 block cipher key"),
            mac: k("aetherion-fs 2026-12 block mac key"),
            tag: k("aetherion-fs 2026-12 synthetic tag key"),
            sb: k("aetherion-fs 2026-12 superblock mac key"),
            xattr: k("aetherion-fs 2026-12 xattr mac key"),
        }
    }

    pub fn sb(&self) -> &[u8; 32] {
        &self.sb
    }

    pub fn xattr(&self) -> &[u8; 32] {
        &self.xattr
    }

    /// The synthetic tag of `plain`.
    pub fn tag(&self, plain: &[u8]) -> [u8; 16] {
        let d = blake3::keyed_hash(&self.tag, plain);
        d.as_bytes()[..16].try_into().expect("16 bytes")
    }

    fn mac(&self, block: u64, level: u8, tag: &[u8; 16], cipher: &[u8]) -> Digest {
        let mut h = Hasher::new_keyed(&self.mac);
        h.update(&block.to_le_bytes()).update(&(cipher.len() as u32).to_le_bytes()).update(&[level]);
        h.update(tag).update(cipher);
        h.finalize()
    }

    fn nonce(tag: &[u8; 16]) -> [u8; 12] {
        tag[..12].try_into().expect("12 bytes")
    }

    /// Encrypt `data` (plaintext with tag `tag`, to live at `block`) in
    /// place; returns the pointer's MAC.
    pub fn seal(&self, block: u64, level: u8, tag: &[u8; 16], data: &mut [u8]) -> Digest {
        chacha20::apply(&self.cipher, &Self::nonce(tag), 0, data);
        self.mac(block, level, tag, data)
    }

    /// Check `data` (the ciphertext `p` names) against `p`'s MAC, then
    /// decrypt it in place and check its tag. `false`: tampered, misplaced
    /// or corrupt (the buffer then holds nothing usable).
    pub fn open(&self, p: &Ptr, data: &mut [u8]) -> bool {
        if !ct_eq(self.mac(p.block, p.level, &p.tag, data).as_bytes(), p.hash.as_bytes()) {
            return false;
        }
        chacha20::apply(&self.cipher, &Self::nonce(&p.tag), 0, data);
        ct_eq(&self.tag(data), &p.tag)
    }
}

/// The wrap keys a passphrase gives under `lock`'s cost and salt.
fn wrap_keys(lock: &LockHeader, passphrase: &[u8], between: &mut dyn FnMut()) -> Result<(Key32, Key32), FsError> {
    if passphrase.len() > MAX_PASSPHRASE {
        return Err(FsError::LockParams);
    }
    if lock.m_kib > MAX_M_KIB || lock.t > MAX_T || lock.p > MAX_P {
        return Err(FsError::LockParams);
    }
    let params = Params { m_kib: lock.m_kib, t: lock.t, p: lock.p };
    let mut kek = Key32::new([0; 32]);
    argon2::argon2id(params, passphrase, &lock.salt, &[], b"aetherion-fs 2026-12 data volume", &mut kek[..], between)
        .map_err(|e| match e {
        argon2::Error::Params => FsError::LockParams,
        argon2::Error::Memory => FsError::NoMemory,
    })?;
    let enc = Key32::new(blake3::derive_key("aetherion-fs 2026-12 wrap cipher key", &kek[..]));
    let mac = Key32::new(blake3::derive_key("aetherion-fs 2026-12 wrap mac key", &kek[..]));
    Ok((enc, mac))
}

fn wrap_mac(key: &[u8; 32], lock: &LockHeader, uuid: &[u8; 16]) -> [u8; 32] {
    let mut h = Hasher::new_keyed(key);
    h.update(b"PLK1");
    for w in [lock.m_kib, lock.t, lock.p] {
        h.update(&w.to_le_bytes());
    }
    h.update(&lock.salt).update(uuid).update(&lock.wrapped);
    *h.finalize().as_bytes()
}

/// A lock header holding `vk` for `passphrase` with `params` and `salt`
/// (both chosen by the caller: the salt must be random).
pub fn wrap(
    vk: &[u8; 32],
    passphrase: &[u8],
    params: Params,
    salt: [u8; 16],
    uuid: &[u8; 16],
    between: &mut dyn FnMut(),
) -> Result<LockHeader, FsError> {
    let mut lock = LockHeader { m_kib: params.m_kib, t: params.t, p: params.p, salt, wrapped: *vk, mac: [0; 32] };
    let (enc, mac) = match wrap_keys(&lock, passphrase, between) {
        Ok(k) => k,
        Err(e) => {
            lock.wrapped.wipe();
            return Err(e);
        }
    };
    chacha20::apply(&enc, &[0; 12], 0, &mut lock.wrapped);
    lock.mac = wrap_mac(&mac, &lock, uuid);
    Ok(lock)
}

/// The volume key `lock` holds, if `passphrase` is the one it was wrapped
/// for ([`FsError::WrongKey`] otherwise).
pub fn unwrap(
    lock: &LockHeader,
    passphrase: &[u8],
    uuid: &[u8; 16],
    between: &mut dyn FnMut(),
) -> Result<Key32, FsError> {
    let (enc, mac) = wrap_keys(lock, passphrase, between)?;
    if !ct_eq(&wrap_mac(&mac, lock, uuid), &lock.mac) {
        return Err(FsError::WrongKey);
    }
    let mut vk = Key32::new(lock.wrapped);
    chacha20::apply(&enc, &[0; 12], 0, &mut vk[..]);
    Ok(vk)
}
