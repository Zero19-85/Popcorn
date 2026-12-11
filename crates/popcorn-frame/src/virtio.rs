//! VirtIO 1.x **modern PCI transport** (spec §4.1): the vendor capabilities
//! that locate the common / notify / ISR / device-specific configuration
//! structures inside the function's memory BARs, and bounded register
//! windows over them.
//!
//! Mechanism only. [`probe`] parses and validates the capability list
//! (types, BAR indices, `offset + length` inside the BAR, notify multiplier),
//! maps each referenced BAR once through [`pci::map_bar`] (so the MSI-X
//! table and PBA stay holes only the frame programs), and hands out a
//! [`Transport`] whose accessors are bounds-checked against the window they
//! name. Feature negotiation, queue setup and everything else a driver does
//! is policy and lives in the safe driver crates (`popcorn-gpu`).
//!
//! Nothing here enables bus mastering: a VirtIO device can DMA only after
//! the driver has attached it to an IOMMU domain and called
//! [`pci::set_bus_master`], which the frame refuses without an enforcing
//! IOMMU.

use alloc::vec::Vec;

use crate::mmio::MmioRegion;
use crate::pci::{self, PciAddress, PciError};

/// PCI vendor ID of VirtIO devices.
pub const VENDOR: u16 = 0x1af4;
/// Modern (non-transitional) device IDs are `0x1040 + virtio device type`.
pub const MODERN_DEVICE_BASE: u16 = 0x1040;

const CAP_VENDOR: u8 = 0x09;
/// Minimum size of the common configuration structure (through `queue_device`).
const COMMON_MIN: u64 = 0x38;

/// One of the configuration structures a VirtIO PCI function exposes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Window {
    /// `virtio_pci_common_cfg` (feature bits, status, queue setup).
    Common,
    /// Queue notification area (doorbells).
    Notify,
    /// ISR status byte (legacy interrupt cause; read clears).
    Isr,
    /// Device-specific configuration (e.g. `virtio_gpu_config`).
    Device,
}

impl Window {
    const fn index(self) -> usize {
        match self {
            Window::Common => 0,
            Window::Notify => 1,
            Window::Isr => 2,
            Window::Device => 3,
        }
    }

    const fn from_cfg_type(t: u8) -> Option<Self> {
        match t {
            1 => Some(Window::Common),
            2 => Some(Window::Notify),
            3 => Some(Window::Isr),
            4 => Some(Window::Device),
            _ => None,
        }
    }
}

/// Why [`probe`] refused a function.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VirtioError {
    /// Not a VirtIO function (vendor ID), or config space unreadable.
    NotVirtio,
    /// A required structure (common, notify, ISR) has no capability.
    Missing(Window),
    /// A capability names a bad BAR, or its range does not fit the BAR,
    /// is too short, or the notify multiplier is malformed.
    BadCapability(Window),
    /// Mapping a BAR failed.
    Pci(PciError),
}

#[derive(Clone, Copy, Debug)]
struct Span {
    /// Index into `Transport::bars`.
    bar: usize,
    offset: u64,
    len: u64,
}

/// A probed VirtIO PCI function: its mapped BARs and validated windows.
/// Dropping it unmaps the BARs.
pub struct Transport {
    addr: PciAddress,
    device_id: u16,
    bars: Vec<(u8, MmioRegion)>,
    windows: [Option<Span>; 4],
    notify_multiplier: u32,
}

impl core::fmt::Debug for Transport {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Transport")
            .field("addr", &self.addr)
            .field("device_id", &self.device_id)
            .field("bars", &self.bars.iter().map(|b| b.0).collect::<Vec<_>>())
            .field("notify_multiplier", &self.notify_multiplier)
            .finish()
    }
}

/// Parse the VirtIO capabilities of `addr` and map the BARs they use.
/// The first capability of each type wins (spec §4.1.4: drivers use the
/// first one they can).
pub fn probe(addr: PciAddress) -> Result<Transport, VirtioError> {
    let id = pci::read32(addr, 0).ok_or(VirtioError::NotVirtio)?;
    if id as u16 != VENDOR {
        return Err(VirtioError::NotVirtio);
    }
    let device_id = (id >> 16) as u16;
    // (window, bar index, offset, length) of the first capability of each type.
    let mut found: [Option<(u8, u64, u64)>; 4] = [None; 4];
    let mut notify_multiplier = 0;
    for (cap_id, off) in pci::capabilities(addr) {
        if cap_id != CAP_VENDOR {
            continue;
        }
        let Some(head) = pci::read32(addr, off) else { continue };
        let cap_len = (head >> 16) as u8;
        let Some(win) = Window::from_cfg_type((head >> 24) as u8) else { continue };
        if found[win.index()].is_some() || cap_len < 16 {
            continue;
        }
        let (Some(w1), Some(w2), Some(w3)) =
            (pci::read32(addr, off + 4), pci::read32(addr, off + 8), pci::read32(addr, off + 12))
        else {
            continue;
        };
        let bar = w1 as u8;
        if bar > 5 {
            // Reserved BAR values: the spec says ignore the capability.
            continue;
        }
        if win == Window::Notify {
            if cap_len < 20 {
                return Err(VirtioError::BadCapability(win));
            }
            notify_multiplier = pci::read32(addr, off + 16).ok_or(VirtioError::BadCapability(win))?;
        }
        found[win.index()] = Some((bar, u64::from(w2), u64::from(w3)));
    }
    let mut bars: Vec<(u8, MmioRegion)> = Vec::new();
    let mut windows = [None; 4];
    for win in [Window::Common, Window::Notify, Window::Isr, Window::Device] {
        let Some((bar, offset, len)) = found[win.index()] else {
            if win == Window::Device {
                continue; // optional (device types without configuration)
            }
            return Err(VirtioError::Missing(win));
        };
        let min = match win {
            Window::Common => COMMON_MIN,
            Window::Notify => 2,
            Window::Isr => 1,
            Window::Device => 1,
        };
        if len < min {
            return Err(VirtioError::BadCapability(win));
        }
        let slot = match bars.iter().position(|(b, _)| *b == bar) {
            Some(i) => i,
            None => {
                let region = pci::map_bar(addr, bar).map_err(VirtioError::Pci)?;
                bars.push((bar, region));
                bars.len() - 1
            }
        };
        if offset.checked_add(len).is_none_or(|end| end > bars[slot].1.len()) {
            return Err(VirtioError::BadCapability(win));
        }
        windows[win.index()] = Some(Span { bar: slot, offset, len });
    }
    // The multiplier is 0 (one doorbell for all queues) or an even number
    // of bytes (spec §4.1.4.4: 2-byte aligned); bound it to keep offsets small.
    if notify_multiplier % 2 != 0 || notify_multiplier > 0x1000 {
        return Err(VirtioError::BadCapability(Window::Notify));
    }
    Ok(Transport { addr, device_id, bars, windows, notify_multiplier })
}

impl Transport {
    /// The PCI function.
    pub fn address(&self) -> PciAddress {
        self.addr
    }

    /// PCI device ID (modern devices: `0x1040 + device type`).
    pub fn device_id(&self) -> u16 {
        self.device_id
    }

    /// Length of a window (0 if the device has none of that kind).
    pub fn window_len(&self, w: Window) -> u64 {
        self.windows[w.index()].map_or(0, |s| s.len)
    }

    /// `notify_off_multiplier` of the notify capability.
    pub fn notify_multiplier(&self) -> u32 {
        self.notify_multiplier
    }

    /// Region + offset for `size` bytes at `off` inside window `w`.
    fn at(&self, w: Window, off: u64, size: u64) -> Option<(&MmioRegion, u64)> {
        let s = self.windows[w.index()]?;
        if off.checked_add(size)? > s.len {
            return None;
        }
        Some((&self.bars[s.bar].1, s.offset + off))
    }

    /// 8-bit read at `off` in `w`.
    pub fn read8(&self, w: Window, off: u64) -> Option<u8> {
        let (r, o) = self.at(w, off, 1)?;
        r.read8(o)
    }

    /// 16-bit read (naturally aligned).
    pub fn read16(&self, w: Window, off: u64) -> Option<u16> {
        let (r, o) = self.at(w, off, 2)?;
        r.read16(o)
    }

    /// 32-bit read (naturally aligned).
    pub fn read32(&self, w: Window, off: u64) -> Option<u32> {
        let (r, o) = self.at(w, off, 4)?;
        r.read32(o)
    }

    /// 8-bit write; `false` if refused.
    pub fn write8(&self, w: Window, off: u64, v: u8) -> bool {
        self.at(w, off, 1).is_some_and(|(r, o)| r.write8(o, v))
    }

    /// 16-bit write; `false` if refused.
    pub fn write16(&self, w: Window, off: u64, v: u16) -> bool {
        self.at(w, off, 2).is_some_and(|(r, o)| r.write16(o, v))
    }

    /// 32-bit write; `false` if refused.
    pub fn write32(&self, w: Window, off: u64, v: u32) -> bool {
        self.at(w, off, 4).is_some_and(|(r, o)| r.write32(o, v))
    }

    /// Ring the doorbell of `queue`, whose `queue_notify_off` (read from the
    /// common configuration after selecting it) is `notify_off`.
    pub fn notify(&self, notify_off: u16, queue: u16) -> bool {
        let off = u64::from(notify_off) * u64::from(self.notify_multiplier);
        self.write16(Window::Notify, off, queue)
    }
}
