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
//! Lock order: `DATA` (sleeping mutex) is held for one volume operation and
//! takes `USB` (sleeping) before the registry spinlock: the device borrows
//! the controllers ([`crate::usb::Borrowed`]) for the operation and gives
//! them back after it, so no sleeping lock is ever taken under a spinlock.
//! `DATA` is never held with `STORAGE`, `LINUX` or any other sleeping mutex.

use alloc::sync::Arc;
use core::sync::atomic::{AtomicBool, Ordering};

use cherub_cap::{CapId, Rights};
use cherub_fs::service::Volume;
use cherub_fs::{BlockDevice, IoError};
use ophanim_agent::sync::Mutex;
use ophanim_agent::{Registry, with_registry};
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
    /// The volume.
    pub volume: Volume<RootDisk>,
    /// `init`'s original (all rights).
    pub cap: CapId,
    /// The partition it lives on.
    pub plan: datapart::DataPlan,
}

/// The `/data` volume (sleeping lock: see the module docs).
pub static DATA: Mutex<Option<Data>> = Mutex::new(None);
static MOUNTED: AtomicBool = AtomicBool::new(false);

/// Mount the boot disk's data partition, if it has one (never formatting).
pub fn init() {
    let Some(part) = usb::data_part() else { return };
    let plan = part.plan;
    let disk = UsbDisk { part, usb: Some(usb::borrow()) };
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
    *DATA.lock() = Some(Data { volume, cap, plan });
    MOUNTED.store(true, Ordering::Release);
}

/// Whether `/data` is served.
pub fn mounted() -> bool {
    MOUNTED.load(Ordering::Acquire)
}

/// `init`'s original capability to the volume.
pub fn init_cap() -> Option<CapId> {
    DATA.lock().as_ref().map(|d| d.cap)
}

/// Run `f` on the volume (`None`: not served), the controllers lent to its
/// device for the call (`DATA`, then `USB`, then the registry).
pub fn with<R>(f: impl FnOnce(&mut Volume<RootDisk>, &mut Registry) -> R) -> Option<R> {
    let mut g = DATA.lock();
    let d = g.as_mut()?;
    let disk = d.volume.fs().device_mut().usb_mut()?;
    disk.lend(usb::borrow());
    let r = with_registry(|reg| f(&mut d.volume, reg));
    let lent = d.volume.fs().device_mut().usb_mut().and_then(UsbDisk::give_back);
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
    Some(alloc::format!("/data SOVDATA #{} {}", p.index, cherub_mm::Bytes(p.fs_blocks * datapart::FS_BLOCK)))
}
