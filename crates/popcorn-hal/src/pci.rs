//! PCI device enumeration and description.
//!
//! The decoding works on any `read(offset) -> Option<u32>` view of a
//! function's configuration space, so it is host-tested; [`enumerate`]
//! plugs in the frame's ECAM reader.

use alloc::vec::Vec;

use popcorn_frame::pci::{self, PciAddress};

/// One PCI function.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PciDevice {
    /// Address.
    pub addr: PciAddress,
    /// Vendor ID.
    pub vendor: u16,
    /// Device ID.
    pub device: u16,
    /// Base class.
    pub class: u8,
    /// Subclass.
    pub subclass: u8,
    /// Programming interface.
    pub prog_if: u8,
    /// Revision.
    pub revision: u8,
    /// Header type (0 endpoint, 1 PCI bridge).
    pub header_type: u8,
    /// MSI capability offset.
    pub msi: Option<u16>,
    /// MSI-X vectors.
    pub msix: Option<u16>,
    /// PCI Express capability offset.
    pub pcie: Option<u16>,
    /// Bus mastering currently enabled.
    pub bus_master: bool,
}

/// Capability IDs found by walking the list (at most 48 entries).
pub fn capabilities(read: &impl Fn(u16) -> Option<u32>) -> Vec<(u8, u16)> {
    let mut out = Vec::new();
    if read(4).is_none_or(|v| v & (1 << 20) == 0) {
        return out;
    }
    let mut ptr = read(0x34).map_or(0, |v| (v & 0xfc) as u16);
    while ptr >= 0x40 && out.len() < 48 {
        let Some(v) = read(ptr) else { break };
        if out.iter().any(|&(_, p)| p == ptr) {
            break; // loop
        }
        out.push((v as u8, ptr));
        ptr = ((v >> 8) & 0xfc) as u16;
    }
    out
}

/// Decode one function's header; `None` if absent.
pub fn describe(addr: PciAddress, read: impl Fn(u16) -> Option<u32>) -> Option<PciDevice> {
    let id = read(0)?;
    if id & 0xffff == 0xffff || id & 0xffff == 0 {
        return None;
    }
    let class = read(8)?;
    let header = read(0xc)?;
    let caps = capabilities(&read);
    let find = |want: u8| caps.iter().find(|&&(c, _)| c == want).map(|&(_, p)| p);
    let msix = find(0x11).and_then(&read).map(|v| ((v >> 16) & 0x7ff) as u16 + 1);
    Some(PciDevice {
        addr,
        vendor: id as u16,
        device: (id >> 16) as u16,
        class: (class >> 24) as u8,
        subclass: (class >> 16) as u8,
        prog_if: (class >> 8) as u8,
        revision: class as u8,
        header_type: ((header >> 16) & 0x7f) as u8,
        msi: find(0x05),
        msix,
        pcie: find(0x10),
        bus_master: read(4).is_some_and(|v| v & 4 != 0),
    })
}

/// Every function the frame's ECAM windows expose.
pub fn enumerate() -> Vec<PciDevice> {
    pci::functions().into_iter().filter_map(|a| describe(a, |off| pci::read32(a, off))).collect()
}

/// First function with `vendor:device`.
pub fn find(devices: &[PciDevice], vendor: u16, device: u16) -> Option<PciDevice> {
    devices.iter().copied().find(|d| d.vendor == vendor && d.device == device)
}

/// NVM Express controllers: class 01 (mass storage), subclass 08 (NVM),
/// programming interface 02 (NVMe I/O controller).
pub const NVME_CLASS: (u8, u8, u8) = (0x01, 0x08, 0x02);

/// Every function with class/subclass/programming interface `class`, in
/// address order.
pub fn find_class(devices: &[PciDevice], class: (u8, u8, u8)) -> impl Iterator<Item = PciDevice> + '_ {
    devices.iter().copied().filter(move |d| (d.class, d.subclass, d.prog_if) == class)
}

/// Short class description.
pub fn class_name(class: u8, subclass: u8) -> &'static str {
    match (class, subclass) {
        (0x01, 0x01) => "IDE",
        (0x01, 0x06) => "SATA",
        (0x01, 0x08) => "NVMe",
        (0x01, _) => "storage",
        (0x02, _) => "network",
        (0x03, _) => "display",
        (0x04, _) => "multimedia",
        (0x06, 0x00) => "host bridge",
        (0x06, 0x01) => "ISA bridge",
        (0x06, 0x04) => "PCI bridge",
        (0x06, _) => "bridge",
        (0x08, 0x06) => "IOMMU",
        (0x08, _) => "system",
        (0x0c, 0x03) => "USB",
        (0x0c, 0x05) => "SMBus",
        (0x0c, _) => "serial bus",
        (0x00, _) | (0xff, _) => "unclassified",
        _ => "other",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A fake config space: 64 dwords.
    fn space(words: &[(u16, u32)]) -> impl Fn(u16) -> Option<u32> {
        let mut m = [0u32; 64];
        for &(off, v) in words {
            m[usize::from(off / 4)] = v;
        }
        move |off| m.get(usize::from(off / 4)).copied()
    }

    fn at() -> PciAddress {
        PciAddress::new(0, 0, 3, 0).unwrap()
    }

    #[test]
    fn edu_like_device() {
        // 1234:11e8, class 00ff00 rev 10, caps: MSI at 0x40 -> PCIe at 0x50 (no MSI-X).
        let s = space(&[
            (0, 0x11e8_1234),
            (4, (1 << 20) | 0x0002),
            (8, 0x00ff_0010),
            (0xc, 0),
            (0x34, 0x40),
            (0x40, 0x0080_5005),
            (0x50, 0x0000_0010),
        ]);
        let d = describe(at(), s).unwrap();
        assert_eq!((d.vendor, d.device, d.class, d.subclass, d.revision), (0x1234, 0x11e8, 0, 0xff, 0x10));
        assert_eq!((d.msi, d.pcie, d.msix), (Some(0x40), Some(0x50), None));
        assert!(!d.bus_master);
    }

    #[test]
    fn msix_and_bus_master() {
        let s = space(&[
            (0, 0x10d3_8086),
            (4, (1 << 20) | 0x0004),
            (8, 0x0200_0000),
            (0x34, 0xa0),
            (0xa0, 0x0004_0011), // MSI-X, 5 vectors, end of list
        ]);
        let d = describe(at(), s).unwrap();
        assert_eq!(d.msix, Some(5));
        assert!(d.bus_master);
        assert_eq!(class_name(d.class, d.subclass), "network");
    }

    #[test]
    fn nvme_found_by_class_code() {
        // QEMU nvme: 1b36:0010, class 010802, MSI-X with 65 vectors.
        let nvme =
            space(&[(0, 0x0010_1b36), (4, (1 << 20) | 0x0002), (8, 0x0108_0202), (0x34, 0x40), (0x40, 0x0040_0011)]);
        let edu = space(&[(0, 0x11e8_1234), (8, 0x00ff_0010)]);
        let sata = space(&[(0, 0x2922_8086), (8, 0x0106_0102)]);
        let at = |d| PciAddress::new(0, 0, d, 0).unwrap();
        let devices = [describe(at(3), edu).unwrap(), describe(at(4), nvme).unwrap(), describe(at(5), sata).unwrap()];
        let found: std::vec::Vec<_> = find_class(&devices, NVME_CLASS).collect();
        assert_eq!(found.len(), 1);
        assert_eq!((found[0].addr, found[0].msix), (at(4), Some(65)));
        assert_eq!(class_name(found[0].class, found[0].subclass), "NVMe");
    }

    #[test]
    fn absent_and_looping_lists() {
        assert!(describe(at(), space(&[(0, 0xffff_ffff)])).is_none());
        // Capability list that points back at itself must terminate.
        let s = space(&[(0, 0x0001_1af4), (4, 1 << 20), (0x34, 0x40), (0x40, 0x0000_4009)]);
        assert_eq!(capabilities(&s), [(0x09, 0x40)]);
        // No capability list bit: nothing walked.
        let s = space(&[(0, 0x0001_1af4), (0x34, 0x40), (0x40, 0x0000_0005)]);
        assert!(capabilities(&s).is_empty());
    }
}
