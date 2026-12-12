//! Formatting helpers for the boot hardware inventory: PCI vendor names,
//! the device kinds the next drivers target (GPU, NVMe, USB, network),
//! pixel-format names and PCI-bridge sanity checks. Pure functions, so the
//! kernel's on-screen summary is host-tested here.

use core::fmt;

use popcorn_frame::framebuffer::PixelFormat;

use crate::pci::PciDevice;

/// What a PCI function is, for the inventory.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum DeviceKind {
    /// Display controller (class 03: VGA, 3D, other).
    Gpu,
    /// NVM Express (01:08).
    Nvme,
    /// USB host controller (0C:03; xHCI is prog-if 0x30).
    Usb,
    /// Network controller (02:00 Ethernet, 02:80 other, e.g. Wi-Fi).
    Network,
    /// Everything else (bridges, audio, SMBus, IOMMU, ...).
    Other,
}

impl DeviceKind {
    /// Classify by class / subclass.
    pub fn of(class: u8, subclass: u8) -> Self {
        match (class, subclass) {
            (0x03, _) => Self::Gpu,
            (0x01, 0x08) => Self::Nvme,
            (0x0c, 0x03) => Self::Usb,
            (0x02, _) => Self::Network,
            _ => Self::Other,
        }
    }

    /// Short label (5 columns).
    pub fn label(self) -> &'static str {
        match self {
            Self::Gpu => "GPU",
            Self::Nvme => "NVMe",
            Self::Usb => "USB",
            Self::Network => "NET",
            Self::Other => "other",
        }
    }
}

/// Host controller interface of a USB function (0C:03 prog-if).
pub fn usb_interface(prog_if: u8) -> &'static str {
    match prog_if {
        0x00 => "UHCI",
        0x10 => "OHCI",
        0x20 => "EHCI",
        0x30 => "xHCI",
        0x40 => "USB4",
        0xfe => "USB device",
        _ => "USB",
    }
}

/// A short subtype for highlighted devices ("VGA", "3D", "xHCI", "Ethernet",
/// "wireless"...).
pub fn subtype(d: &PciDevice) -> &'static str {
    match (d.class, d.subclass) {
        (0x03, 0x00) => "VGA",
        (0x03, 0x02) => "3D",
        (0x03, _) => "display",
        (0x01, 0x08) if d.prog_if == 0x02 => "NVMe",
        (0x01, 0x08) => "NVM",
        (0x0c, 0x03) => usb_interface(d.prog_if),
        (0x02, 0x00) => "Ethernet",
        (0x02, 0x80) => "wireless/other",
        (0x02, _) => "network",
        _ => crate::pci::class_name(d.class, d.subclass),
    }
}

/// Well-known PCI vendor IDs (desktop GPUs, chipsets, NICs, SSDs, QEMU).
pub fn vendor_name(vendor: u16) -> Option<&'static str> {
    Some(match vendor {
        0x10de => "NVIDIA",
        0x1002 => "AMD/ATI",
        0x1022 => "AMD",
        0x8086 => "Intel",
        0x10ec => "Realtek",
        0x14e4 => "Broadcom",
        0x1d6a => "Aquantia",
        0x17cb => "Qualcomm",
        0x168c => "Qualcomm Atheros",
        0x14c3 => "MediaTek",
        0x1b21 => "ASMedia",
        0x144d => "Samsung",
        0x15b7 => "SanDisk/WD",
        0x1e0f => "KIOXIA",
        0x2646 => "Kingston",
        0x1987 => "Phison",
        0xc0a9 => "Micron/Crucial",
        0x1c5c => "SK hynix",
        0x126f => "Silicon Motion",
        0x1cc1 => "ADATA",
        0x1e4b => "MAXIO",
        0x1b4b => "Marvell",
        0x1912 => "Renesas",
        0x1106 => "VIA",
        0x1b36 => "Red Hat (QEMU)",
        0x1af4 => "Red Hat (VirtIO)",
        0x1234 => "QEMU",
        _ => return None,
    })
}

/// Name of a pixel layout as UEFI GOP calls it, from its masks.
pub fn pixel_format_name(f: PixelFormat) -> &'static str {
    if f == PixelFormat::BGRX {
        "BGRX8888"
    } else if f == PixelFormat::RGBX {
        "RGBX8888"
    } else {
        "bitmask"
    }
}

/// `bb:dd.f cc:ss vvvv:dddd` (23 columns; the segment is shown only when
/// it is not 0).
#[derive(Clone, Copy, Debug)]
pub struct Compact<'a>(pub &'a PciDevice);

impl fmt::Display for Compact<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let d = self.0;
        if d.addr.segment() != 0 {
            write!(f, "{:04x}:", d.addr.segment())?;
        }
        write!(
            f,
            "{:02x}:{:02x}.{} {:02x}:{:02x} {:04x}:{:04x}",
            d.addr.bus(),
            d.addr.device(),
            d.addr.function(),
            d.class,
            d.subclass,
            d.vendor,
            d.device
        )
    }
}

/// Width of one [`Compact`] entry on segment 0.
pub const COMPACT_WIDTH: usize = 23;

/// How many entries of `width` columns (plus `gap`) fit after an `indent`
/// on a line of `cols` columns (at least 1).
pub fn per_line(cols: usize, indent: usize, width: usize, gap: usize) -> usize {
    (cols.saturating_sub(indent) + gap).checked_div(width + gap).unwrap_or(0).max(1)
}

/// What is wrong with a PCI-to-PCI bridge's bus numbers, if anything.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BridgeProblem {
    /// Firmware left the bridge unconfigured (secondary bus 0 or above the
    /// subordinate bus): devices behind it are not enumerated.
    Unassigned,
    /// Its buses lie (partly) outside every ECAM window of its segment:
    /// devices there cannot be reached.
    OutsideEcam,
}

/// Check a bridge whose secondary/subordinate bus numbers are `secondary`
/// and `subordinate`, on a segment whose ECAM windows cover `windows`
/// (inclusive bus ranges).
pub fn check_bridge(secondary: u8, subordinate: u8, windows: &[(u8, u8)]) -> Option<BridgeProblem> {
    if secondary == 0 || subordinate < secondary {
        return Some(BridgeProblem::Unassigned);
    }
    let covered = |bus: u8| windows.iter().any(|&(s, e)| (s..=e).contains(&bus));
    if !(secondary..=subordinate).all(covered) {
        return Some(BridgeProblem::OutsideEcam);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::ToString;

    use popcorn_frame::pci::PciAddress;

    /// `at` = (segment, bus, device, function), `class` = (class, subclass, prog-if),
    /// `id` = (vendor, device).
    fn dev(at: (u16, u8, u8, u8), class: (u8, u8, u8), id: (u16, u16)) -> PciDevice {
        let ((seg, bus, d, f), (class, sub, prog_if), (vendor, device)) = (at, class, id);
        PciDevice {
            addr: PciAddress::new(seg, bus, d, f).unwrap(),
            vendor,
            device,
            class,
            subclass: sub,
            prog_if,
            revision: 0,
            header_type: 0,
            msi: None,
            msix: None,
            pcie: None,
            bus_master: false,
        }
    }

    #[test]
    fn kinds_and_names() {
        let gpu = dev((0, 0x01, 0, 0), (0x03, 0x00, 0), (0x10de, 0x2b85));
        let nvme = dev((0, 0x02, 0, 0), (0x01, 0x08, 0x02), (0x144d, 0xa80c));
        let xhci = dev((0, 0x0e, 0, 3), (0x0c, 0x03, 0x30), (0x1022, 0x15b6));
        let eth = dev((0, 0x05, 0, 0), (0x02, 0x00, 0), (0x10ec, 0x8125));
        let wifi = dev((0, 0x06, 0, 0), (0x02, 0x80, 0), (0x14c3, 0x0616));
        let host = dev((0, 0, 0, 0), (0x06, 0x00, 0), (0x1022, 0x14d8));
        let kinds = [gpu, nvme, xhci, eth, wifi, host].map(|d| DeviceKind::of(d.class, d.subclass));
        use DeviceKind::*;
        assert_eq!(kinds, [Gpu, Nvme, Usb, Network, Network, Other]);
        assert_eq!(
            [gpu, nvme, xhci, eth, wifi].map(|d| subtype(&d)),
            ["VGA", "NVMe", "xHCI", "Ethernet", "wireless/other"]
        );
        assert_eq!(subtype(&dev((0, 1, 0, 0), (0x03, 0x02, 0), (0x10de, 1))), "3D");
        assert_eq!(subtype(&host), "host bridge");
        assert_eq!(vendor_name(0x10de), Some("NVIDIA"));
        assert_eq!(vendor_name(0x1022), Some("AMD"));
        assert_eq!(vendor_name(0xabcd), None);
        assert_eq!(usb_interface(0x20), "EHCI");
        assert!(Gpu < Nvme && Network < Other, "inventory order");
    }

    #[test]
    fn compact_entries() {
        let xhci = dev((0, 0x0e, 0, 3), (0x0c, 0x03, 0x30), (0x1022, 0x15b6));
        let s = Compact(&xhci).to_string();
        assert_eq!(s, "0e:00.3 0c:03 1022:15b6");
        assert_eq!(s.len(), COMPACT_WIDTH);
        let far = dev((1, 0x80, 0x1f, 7), (0x02, 0x00, 0), (0x8086, 0x125c));
        assert_eq!(Compact(&far).to_string(), "0001:80:1f.7 02:00 8086:125c");
        // 240 columns (1080p), 4-column indent, 2-column gaps: 9 per line.
        assert_eq!(per_line(240, 14, COMPACT_WIDTH, 2), 9);
        assert_eq!(per_line(100, 14, COMPACT_WIDTH, 2), 3);
        assert_eq!(per_line(10, 14, COMPACT_WIDTH, 2), 1, "never zero");
    }

    #[test]
    fn pixel_formats() {
        assert_eq!(pixel_format_name(PixelFormat::BGRX), "BGRX8888");
        assert_eq!(pixel_format_name(PixelFormat::RGBX), "RGBX8888");
        let odd =
            PixelFormat { red_size: 5, red_shift: 11, green_size: 6, green_shift: 5, blue_size: 5, blue_shift: 0 };
        assert_eq!(pixel_format_name(odd), "bitmask");
    }

    #[test]
    fn bridges() {
        let ecam = [(0x00, 0x7f)];
        assert_eq!(check_bridge(0x01, 0x01, &ecam), None);
        assert_eq!(check_bridge(0x10, 0x7f, &ecam), None);
        assert_eq!(check_bridge(0x00, 0x00, &ecam), Some(BridgeProblem::Unassigned));
        assert_eq!(check_bridge(0x05, 0x04, &ecam), Some(BridgeProblem::Unassigned));
        assert_eq!(check_bridge(0x70, 0x90, &ecam), Some(BridgeProblem::OutsideEcam));
        assert_eq!(check_bridge(0x80, 0x80, &ecam), Some(BridgeProblem::OutsideEcam));
        // Two windows that together cover the range.
        assert_eq!(check_bridge(0x70, 0x90, &[(0x00, 0x7f), (0x80, 0xff)]), None);
        assert_eq!(check_bridge(0x01, 0x01, &[]), Some(BridgeProblem::OutsideEcam));
    }
}
