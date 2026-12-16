//! The persistent `/data` volume (issue #27c-1): an AetherionFS volume on the
//! boot disk's `SOVDATA` partition ([`crate::usb::DataPart`], the second and
//! last USB write window), served as `Object::Volume(`[`DATA_VOLUME`]`)`
//! and mounted by the Linux personality at `/data` (capability kind 14).
//!
//! It is mounted only when `usb::init` identified the boot disk uniquely and
//! found the partition, after `attest::init` (the attribute key derives from
//! the machine key, [`crate::storage::volume_key`]). It is **never
//! formatted** here: a partition without a valid AetherionFS superblock
//! stays unmounted (the host formats it: `cargo xtask usb-image --data`).
//! `init` holds the original capability; the personality gets READ | WRITE |
//! EXECUTE | GRANT.
//!
//! **Encrypted volumes** (format version 3, issue #27c-2: `cherub_fs::crypt`)
//! are served *locked*: the capability exists, nothing on the volume is
//! readable, until [`unlock`] (the personality's `/dev/aetherion-data`)
//! derives the key from a passphrase (Argon2id under the volume's lock
//! header, with `USB` given back: input keeps flowing) and mounts it. A
//! wrong passphrase doubles the wait before the next attempt (1 s, 2 s, ...
//! [`MAX_BACKOFF_SHIFT`]); the attribute key is then the volume's own, so
//! the stick works on any machine that knows the passphrase.
//!
//! Lock order: `DATA` (sleeping mutex) is held for one volume operation and
//! takes `USB` (sleeping) before the registry spinlock: the device borrows
//! the controllers ([`crate::usb::Borrowed`]) for the operation and gives
//! them back after it, so no sleeping lock is ever taken under a spinlock.
//! `DATA` is never held with `STORAGE`, `LINUX` or any other sleeping mutex.

use alloc::sync::Arc;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use cherub_cap::{CapId, Rights};
use cherub_fs::service::Volume;
use cherub_fs::{AetherionFs, BlockDevice, FsError, IoError};
use ophanim_agent::sync::Mutex;
use ophanim_agent::{Object, Registry, sched, with_registry};
use seraph_hal::datapart;

use crate::storage::RootDisk;
use crate::usb::{self, Borrowed, DataPart};
use crate::{ipc, kprintln};

/// The `/data` volume's id.
pub const DATA_VOLUME: u64 = 2;

/// The data partition as an AetherionFS block device. It reaches the disk
/// only while the controllers are lent to it ([`UsbDisk::lend`]).
pub struct UsbDisk {
    part: Arc<DataPart>,
    usb: Option<Borrowed>,
}

impl core::fmt::Debug for UsbDisk {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "UsbDisk({} partition #{} {} blocks)", self.part.ctrl, self.part.plan.index, self.part.plan.fs_blocks)
    }
}

impl UsbDisk {
    /// Lend it the controllers for one operation.
    pub fn lend(&mut self, b: Borrowed) {
        self.usb = Some(b);
    }

    /// Take them back.
    pub fn give_back(&mut self) -> Option<Borrowed> {
        self.usb.take()
    }
}

fn io(e: seraph_usb::UsbError) -> IoError {
    match e {
        seraph_usb::UsbError::OutOfRange => IoError::OutOfRange,
        _ => IoError::Device(0x3_0000),
    }
}

impl BlockDevice for UsbDisk {
    fn block_count(&self) -> u64 {
        self.part.plan.fs_blocks
    }
    fn read_blocks(&mut self, start: u64, buf: &mut [u8]) -> Result<(), IoError> {
        let b = self.usb.as_mut().ok_or(IoError::Device(0x3_0001))?;
        usb::data_read(b, &self.part, start, buf).map_err(io)
    }
    fn write_blocks(&mut self, start: u64, data: &[u8]) -> Result<(), IoError> {
        let b = self.usb.as_mut().ok_or(IoError::Device(0x3_0001))?;
        usb::data_write(b, &self.part, start, data).map_err(io)
    }
    fn flush(&mut self) -> Result<(), IoError> {
        let b = self.usb.as_mut().ok_or(IoError::Device(0x3_0001))?;
        usb::data_flush(b, &self.part).map_err(io)
    }
}

/// The served volume and `init`'s original capability to it.
pub struct Data {
    /// The volume (`None` while an encrypted one is locked).
    pub volume: Option<Volume<RootDisk>>,
    /// `init`'s original (all rights).
    pub cap: CapId,
    /// The partition it lives on.
    pub plan: datapart::DataPlan,
    part: Arc<DataPart>,
}

/// The `/data` volume (sleeping lock: see the module docs).
pub static DATA: Mutex<Option<Data>> = Mutex::new(None);

/// What [`state`] reports (the `/dev/aetherion-data` status words).
pub mod state {
    /// No data partition is served.
    pub const NONE: u32 = 0;
    /// An encrypted volume waits for its passphrase.
    pub const LOCKED: u32 = 1;
    /// An encrypted volume is unlocked and mounted.
    pub const UNLOCKED: u32 = 2;
    /// A plain (unencrypted) volume is mounted.
    pub const PLAIN: u32 = 3;
}
static STATE: AtomicU32 = AtomicU32::new(state::NONE);
/// Wrong passphrases since the last unlock.
static FAILURES: AtomicU32 = AtomicU32::new(0);
/// No attempt before this time ([`crate::platform::now_ns`]).
static RETRY_AT: AtomicU64 = AtomicU64::new(0);
/// The wait after `n` wrong passphrases is 1 s << min(n - 1, this).
pub const MAX_BACKOFF_SHIFT: u32 = 8;

/// Mount the boot disk's data partition, if it has one (never formatting).
pub fn init() {
    let Some(part) = usb::data_part() else { return };
    let plan = part.plan;
    let mut disk = UsbDisk { part: part.clone(), usb: Some(usb::borrow()) };
    let locks = AetherionFs::lock_headers(&mut disk);
    if let Ok(l) = &locks
        && let Some((_, lock)) = l.first()
    {
        drop(disk.give_back());
        let init = ipc::init_agent();
        let cap = with_registry(|r| r.grant_original(init, Object::Volume(DATA_VOLUME), Rights::ALL))
            .unwrap_or_else(|e| panic!("data volume cap: {e:?}"));
        kprintln!(
            "  data        {} partition #{} ({}) holds an encrypted AetherionFS volume (Argon2id {} MiB, t = {}, p = {}): locked until /dev/aetherion-data unlocks it",
            datapart::NAME,
            plan.index,
            cherub_mm::Bytes(plan.fs_blocks * datapart::FS_BLOCK),
            lock.m_kib / 1024,
            lock.t,
            lock.p
        );
        *DATA.lock() = Some(Data { volume: None, cap, plan, part });
        STATE.store(state::LOCKED, Ordering::Release);
        return;
    }
    // A failed mount drops the disk and gives the controllers back.
    let mut fs = match crate::storage::mount_disk(RootDisk::Usb(disk)) {
        Ok(fs) => fs,
        Err(e) => {
            kprintln!(
                "  data        \x1b[93m{} partition #{} holds no AetherionFS volume ({:?}): not mounted, never formatted\x1b[0m",
                datapart::NAME,
                plan.index,
                e
            );
            return;
        }
    };
    drop(fs.device_mut().usb_mut().and_then(UsbDisk::give_back));
    let i = fs.info();
    let volume = Volume::new(DATA_VOLUME, fs);
    let init = ipc::init_agent();
    let cap =
        with_registry(|r| volume.grant(r, init, Rights::ALL)).unwrap_or_else(|e| panic!("data volume cap: {e:?}"));
    kprintln!(
        "  data        aetherionfs mounted /data on the boot disk's {} (partition #{}, {}): generation {}, {} of {} blocks in use, root {}",
        datapart::NAME,
        plan.index,
        cherub_mm::Bytes(plan.fs_blocks * datapart::FS_BLOCK),
        i.generation,
        i.used_blocks,
        i.total_blocks,
        i.root_digest.short(8)
    );
    *DATA.lock() = Some(Data { volume: Some(volume), cap, plan, part });
    STATE.store(state::PLAIN, Ordering::Release);
}

/// Whether a `/data` volume is served (locked or not).
pub fn served() -> bool {
    STATE.load(Ordering::Acquire) != state::NONE
}

/// Whether an encrypted `/data` volume waits for its passphrase.
pub fn locked() -> bool {
    STATE.load(Ordering::Acquire) == state::LOCKED
}

/// (state, wrong passphrases since the last unlock, milliseconds before the
/// next attempt is taken). Lock-free.
pub fn status() -> (u32, u32, u64) {
    let wait = RETRY_AT.load(Ordering::Acquire).saturating_sub(crate::platform::now_ns());
    (STATE.load(Ordering::Acquire), FAILURES.load(Ordering::Acquire), wait.div_ceil(1_000_000))
}

/// Why [`unlock`] refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnlockError {
    /// No encrypted volume is served.
    NoVolume,
    /// It is unlocked already.
    Already,
    /// Too soon after a wrong passphrase.
    Backoff,
    /// Not the volume's passphrase.
    WrongKey,
    /// The lock header asks for more than the caps (or the passphrase is too long).
    Params,
    /// The key-derivation memory could not be had.
    NoMemory,
    /// The device, or the volume behind the key, failed.
    Io,
}

/// Unlock the encrypted `/data` volume with `passphrase` and mount it.
/// Argon2id runs with `DATA` held (one attempt at a time) and `USB` given
/// back; between its segments the thread blocks for a tick, so this CPU
/// takes its interrupts and shootdowns.
pub fn unlock(passphrase: &[u8]) -> Result<(), UnlockError> {
    let mut g = DATA.lock();
    let d = g.as_mut().ok_or(UnlockError::NoVolume)?;
    match STATE.load(Ordering::Acquire) {
        state::LOCKED => {}
        state::UNLOCKED => return Err(UnlockError::Already),
        _ => return Err(UnlockError::NoVolume),
    }
    if crate::platform::now_ns() < RETRY_AT.load(Ordering::Acquire) {
        return Err(UnlockError::Backoff);
    }
    let mut disk = UsbDisk { part: d.part.clone(), usb: Some(usb::borrow()) };
    let locks = AetherionFs::lock_headers(&mut disk);
    drop(disk.give_back());
    let locks = locks.map_err(|_| UnlockError::Io)?;
    let mut between = || sched::block(Some(crate::platform::now_ns() + 1));
    let mut found = None;
    let mut err = UnlockError::WrongKey;
    for (uuid, lock) in &locks {
        match cherub_fs::crypt::unwrap(lock, passphrase, uuid, &mut between) {
            Ok(vk) => {
                found = Some(vk);
                break;
            }
            Err(FsError::WrongKey) => {}
            Err(FsError::NoMemory) => err = UnlockError::NoMemory,
            Err(_) => err = UnlockError::Params,
        }
    }
    let Some(vk) = found else {
        if err == UnlockError::WrongKey {
            let n = FAILURES.fetch_add(1, Ordering::AcqRel) + 1;
            let wait = 1_000_000_000u64 << (n - 1).min(MAX_BACKOFF_SHIFT);
            RETRY_AT.store(crate::platform::now_ns() + wait, Ordering::Release);
        }
        return Err(err);
    };
    disk.lend(usb::borrow());
    let mut fs = match AetherionFs::mount_unlocked(RootDisk::Usb(disk), &vk) {
        Ok(fs) => fs,
        Err(e) => {
            kprintln!("  data        \x1b[91munlocked, but the volume does not mount: {:?}\x1b[0m", e);
            return Err(UnlockError::Io);
        }
    };
    drop(vk);
    fs.set_clock(crate::platform::realtime_ns);
    drop(fs.device_mut().usb_mut().and_then(UsbDisk::give_back));
    let i = fs.info();
    kprintln!(
        "  data        aetherionfs unlocked /data ({} partition #{}): generation {}, {} of {} blocks in use, root {}",
        datapart::NAME,
        d.plan.index,
        i.generation,
        i.used_blocks,
        i.total_blocks,
        i.root_digest.short(8)
    );
    d.volume = Some(Volume::new(DATA_VOLUME, fs));
    FAILURES.store(0, Ordering::Release);
    RETRY_AT.store(0, Ordering::Release);
    STATE.store(state::UNLOCKED, Ordering::Release);
    Ok(())
}

/// `init`'s original capability to the volume.
pub fn init_cap() -> Option<CapId> {
    DATA.lock().as_ref().map(|d| d.cap)
}

/// Run `f` on the volume (`None`: not served), the controllers lent to its
/// device for the call (`DATA`, then `USB`, then the registry).
pub fn with<R>(f: impl FnOnce(&mut Volume<RootDisk>, &mut Registry) -> R) -> Option<R> {
    let mut g = DATA.lock();
    let v = g.as_mut()?.volume.as_mut()?;
    let disk = v.fs().device_mut().usb_mut()?;
    disk.lend(usb::borrow());
    let r = with_registry(|reg| f(v, reg));
    let lent = v.fs().device_mut().usb_mut().and_then(UsbDisk::give_back);
    drop(lent);
    Some(r)
}

/// Commit the volume (power transitions). `None`: not served.
pub fn commit() -> Option<Result<(), cherub_fs::FsError>> {
    with(|v, _| v.fs().commit().map(|_| ()))
}

/// The inventory's words for it.
pub fn describe() -> Option<alloc::string::String> {
    let p = DATA.lock().as_ref()?.plan;
    let how = match STATE.load(Ordering::Acquire) {
        state::LOCKED => " (encrypted, locked)",
        state::UNLOCKED => " (encrypted)",
        _ => "",
    };
    Some(alloc::format!("/data SOVDATA #{} {}{how}", p.index, cherub_mm::Bytes(p.fs_blocks * datapart::FS_BLOCK)))
}
