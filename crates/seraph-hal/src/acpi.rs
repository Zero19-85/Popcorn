//! ACPI table parsers (policy side of the ACPI walker).
//!
//! `seraph_frame::acpi` finds, checksums and copies the tables; this module
//! interprets the copies. Every parser is a pure function over a byte slice,
//! bounds-checked throughout (a malformed table yields an error or is
//! skipped, never a panic), and host-tested.
//!
//! * MADT (`APIC`): local APIC / x2APIC CPUs, I/O APICs, source overrides, NMIs.
//! * MCFG: PCIe ECAM windows.
//! * DMAR: Intel VT-d remapping hardware units, reserved memory, scopes.
//! * IVRS: AMD-Vi IOMMUs (IVHD 0x10/0x11/0x40, de-duplicated) and the
//!   device-ID ranges behind each.
//! * FADT (`FACP`): ACPI PM timer, boot-architecture flags, reset support.
//! * DSDT: the `\_S5_` (soft-off) sleep types, by a bounded scan for the one
//!   AML package (no interpreter).
//! * HPET.

use alloc::vec::Vec;
use core::fmt;

/// Size of the common table header.
pub const HEADER_LEN: usize = 36;

/// Why a table could not be parsed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParseError {
    /// Shorter than its header or fixed fields.
    Truncated,
    /// Signature is not the one this parser handles.
    WrongSignature,
    /// The bytes do not sum to zero.
    BadChecksum,
    /// The header length disagrees with the slice.
    BadLength,
}

fn u8_at(b: &[u8], off: usize) -> Option<u8> {
    b.get(off).copied()
}
fn u16_at(b: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(off..off + 2)?.try_into().ok()?))
}
fn u32_at(b: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(off..off + 4)?.try_into().ok()?))
}
fn u64_at(b: &[u8], off: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(off..off + 8)?.try_into().ok()?))
}

/// Sum of all bytes is zero.
pub fn checksum_ok(bytes: &[u8]) -> bool {
    bytes.iter().fold(0u8, |a, &b| a.wrapping_add(b)) == 0
}

/// Common System Description Table header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SdtHeader {
    /// Signature, e.g. `*b"APIC"`.
    pub signature: [u8; 4],
    /// Total length including the header.
    pub length: u32,
    /// Table revision.
    pub revision: u8,
    /// OEM ID.
    pub oem_id: [u8; 6],
    /// OEM table ID.
    pub oem_table_id: [u8; 8],
}

/// Parse and validate the header of `bytes` (length and checksum).
pub fn header(bytes: &[u8]) -> Result<SdtHeader, ParseError> {
    if bytes.len() < HEADER_LEN {
        return Err(ParseError::Truncated);
    }
    let length = u32_at(bytes, 4).ok_or(ParseError::Truncated)?;
    if length as usize != bytes.len() {
        return Err(ParseError::BadLength);
    }
    if !checksum_ok(bytes) {
        return Err(ParseError::BadChecksum);
    }
    let mut h = SdtHeader { signature: [0; 4], length, revision: bytes[8], oem_id: [0; 6], oem_table_id: [0; 8] };
    h.signature.copy_from_slice(&bytes[0..4]);
    h.oem_id.copy_from_slice(&bytes[10..16]);
    h.oem_table_id.copy_from_slice(&bytes[16..24]);
    Ok(h)
}

fn expect(bytes: &[u8], sig: &[u8; 4], fixed: usize) -> Result<SdtHeader, ParseError> {
    let h = header(bytes)?;
    if &h.signature != sig {
        return Err(ParseError::WrongSignature);
    }
    if bytes.len() < fixed {
        return Err(ParseError::Truncated);
    }
    Ok(h)
}

/// Iterate `(type, body)` records of `type_size`+`len_size` headers starting
/// at `off`; stops at the first malformed record (len 0 or overrun).
fn records(b: &[u8], mut off: usize, wide: bool) -> impl Iterator<Item = (u16, &[u8])> {
    core::iter::from_fn(move || {
        let (kind, len) = if wide {
            (u16_at(b, off)?, usize::from(u16_at(b, off + 2)?))
        } else {
            (u16::from(u8_at(b, off)?), usize::from(u8_at(b, off + 1)?))
        };
        let min = if wide { 4 } else { 2 };
        if len < min || off + len > b.len() {
            return None;
        }
        let body = &b[off..off + len];
        off += len;
        Some((kind, body))
    })
}

// ---------------------------------------------------------------------------
// MADT
// ---------------------------------------------------------------------------

/// A processor's local (x2)APIC from the MADT.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MadtCpu {
    /// ACPI processor UID.
    pub uid: u32,
    /// (x2)APIC ID.
    pub apic_id: u32,
    /// Usable now.
    pub enabled: bool,
    /// Can be brought online later.
    pub online_capable: bool,
    /// Described by an x2APIC (type 9) entry.
    pub x2apic_entry: bool,
}

/// An I/O APIC.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IoApic {
    /// I/O APIC ID.
    pub id: u8,
    /// MMIO base.
    pub address: u32,
    /// First global system interrupt it handles.
    pub gsi_base: u32,
}

/// An interrupt source override (ISA IRQ -> GSI).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SourceOverride {
    /// Bus (0 = ISA).
    pub bus: u8,
    /// Bus-relative IRQ.
    pub source: u8,
    /// Global system interrupt.
    pub gsi: u32,
    /// MPS INTI flags (polarity, trigger).
    pub flags: u16,
}

/// A local APIC NMI wiring.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LocalNmi {
    /// Processor UID (`u32::MAX` / 0xFF = all).
    pub uid: u32,
    /// LINT pin (0/1).
    pub lint: u8,
    /// MPS INTI flags.
    pub flags: u16,
}

/// Parsed MADT.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Madt {
    /// 32-bit local APIC MMIO address (unused in x2APIC mode).
    pub local_apic_address: u64,
    /// PCAT_COMPAT: dual 8259 PICs present (Aetherion masks them).
    pub pcat_compat: bool,
    /// Processors.
    pub cpus: Vec<MadtCpu>,
    /// I/O APICs.
    pub ioapics: Vec<IoApic>,
    /// Source overrides.
    pub overrides: Vec<SourceOverride>,
    /// Local NMIs.
    pub nmis: Vec<LocalNmi>,
    /// Entries of unknown type (skipped).
    pub unknown: usize,
}

impl Madt {
    /// Processors that are enabled now.
    pub fn enabled_cpus(&self) -> impl Iterator<Item = &MadtCpu> {
        self.cpus.iter().filter(|c| c.enabled)
    }
}

/// Parse a MADT (`APIC`).
pub fn parse_madt(bytes: &[u8]) -> Result<Madt, ParseError> {
    expect(bytes, b"APIC", 44)?;
    let mut m = Madt {
        local_apic_address: u64::from(u32_at(bytes, 36).ok_or(ParseError::Truncated)?),
        pcat_compat: u32_at(bytes, 40).ok_or(ParseError::Truncated)? & 1 != 0,
        ..Madt::default()
    };
    for (kind, e) in records(bytes, 44, false) {
        match (kind, e.len()) {
            (0, 8..) => {
                let flags = u32_at(e, 4).unwrap_or(0);
                m.cpus.push(MadtCpu {
                    uid: u32::from(e[2]),
                    apic_id: u32::from(e[3]),
                    enabled: flags & 1 != 0,
                    online_capable: flags & 2 != 0,
                    x2apic_entry: false,
                });
            }
            (1, 12..) => m.ioapics.push(IoApic {
                id: e[2],
                address: u32_at(e, 4).unwrap_or(0),
                gsi_base: u32_at(e, 8).unwrap_or(0),
            }),
            (2, 10..) => m.overrides.push(SourceOverride {
                bus: e[2],
                source: e[3],
                gsi: u32_at(e, 4).unwrap_or(0),
                flags: u16_at(e, 8).unwrap_or(0),
            }),
            (4, 6..) => m.nmis.push(LocalNmi {
                uid: if e[2] == 0xff { u32::MAX } else { u32::from(e[2]) },
                flags: u16_at(e, 3).unwrap_or(0),
                lint: e[5],
            }),
            (5, 12..) => m.local_apic_address = u64_at(e, 4).unwrap_or(m.local_apic_address),
            (9, 16..) => {
                let flags = u32_at(e, 8).unwrap_or(0);
                m.cpus.push(MadtCpu {
                    uid: u32_at(e, 12).unwrap_or(0),
                    apic_id: u32_at(e, 4).unwrap_or(0),
                    enabled: flags & 1 != 0,
                    online_capable: flags & 2 != 0,
                    x2apic_entry: true,
                });
            }
            (0xA, 12..) => {
                m.nmis.push(LocalNmi { uid: u32_at(e, 4).unwrap_or(0), flags: u16_at(e, 2).unwrap_or(0), lint: e[8] })
            }
            _ => m.unknown += 1,
        }
    }
    Ok(m)
}

// ---------------------------------------------------------------------------
// MCFG
// ---------------------------------------------------------------------------

/// One PCIe enhanced configuration (ECAM) window.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EcamWindow {
    /// Physical base (of bus 0, even if `bus_start > 0`).
    pub base: u64,
    /// PCI segment group.
    pub segment: u16,
    /// First bus decoded.
    pub bus_start: u8,
    /// Last bus decoded.
    pub bus_end: u8,
}

impl EcamWindow {
    /// Physical address of the first decoded bus's config space.
    pub fn first_bus_address(&self) -> u64 {
        self.base + (u64::from(self.bus_start) << 20)
    }

    /// Bytes decoded (1 MiB per bus).
    pub fn len(&self) -> u64 {
        (u64::from(self.bus_end.saturating_sub(self.bus_start)) + 1) << 20
    }

    /// Never empty (at least one bus).
    pub fn is_empty(&self) -> bool {
        false
    }
}

/// Parse an MCFG.
pub fn parse_mcfg(bytes: &[u8]) -> Result<Vec<EcamWindow>, ParseError> {
    expect(bytes, b"MCFG", 44)?;
    Ok(bytes[44..]
        .as_chunks::<16>()
        .0
        .iter()
        .filter_map(|c| {
            let w = EcamWindow { base: u64_at(c, 0)?, segment: u16_at(c, 8)?, bus_start: c[10], bus_end: c[11] };
            (w.bus_end >= w.bus_start).then_some(w)
        })
        .collect())
}

// ---------------------------------------------------------------------------
// DMAR (Intel VT-d)
// ---------------------------------------------------------------------------

/// Kind of a DMAR device scope entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScopeKind {
    /// PCI endpoint.
    Endpoint,
    /// PCI-PCI bridge (covers its subordinate buses).
    Bridge,
    /// I/O APIC.
    IoApic,
    /// HPET.
    Hpet,
    /// ACPI namespace device.
    Namespace,
    /// Unknown type.
    Other(u8),
}

/// A DMAR device scope: the device a path resolves to (first hop only;
/// multi-hop paths keep the start bus and the final dev/fn).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeviceScope {
    /// Kind.
    pub kind: ScopeKind,
    /// Enumeration ID (I/O APIC / HPET ID).
    pub enumeration_id: u8,
    /// Start bus.
    pub bus: u8,
    /// Device (last path hop).
    pub device: u8,
    /// Function (last path hop).
    pub function: u8,
    /// Path hops.
    pub hops: u8,
}

fn parse_scopes(mut b: &[u8]) -> Vec<DeviceScope> {
    let mut out = Vec::new();
    while b.len() >= 6 {
        let len = usize::from(b[1]);
        if len < 6 || len > b.len() {
            break;
        }
        let path = &b[6..len];
        let (device, function) = path.as_chunks::<2>().0.last().map_or((0, 0), |p| (p[0], p[1]));
        out.push(DeviceScope {
            kind: match b[0] {
                1 => ScopeKind::Endpoint,
                2 => ScopeKind::Bridge,
                3 => ScopeKind::IoApic,
                4 => ScopeKind::Hpet,
                5 => ScopeKind::Namespace,
                k => ScopeKind::Other(k),
            },
            enumeration_id: b[4],
            bus: b[5],
            device,
            function,
            hops: (path.len() / 2) as u8,
        });
        b = &b[len..];
    }
    out
}

/// A DMA remapping hardware unit (DRHD).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Drhd {
    /// Register base (physical).
    pub register_base: u64,
    /// Register set size in bytes (from the size field, >= 4 KiB).
    pub register_bytes: u64,
    /// PCI segment.
    pub segment: u16,
    /// INCLUDE_PCI_ALL: covers every device of the segment not claimed by another unit.
    pub include_all: bool,
    /// Explicit device scopes.
    pub scopes: Vec<DeviceScope>,
}

/// A reserved memory region a device needs identity-mapped (RMRR).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rmrr {
    /// PCI segment.
    pub segment: u16,
    /// Base (physical, 4K aligned).
    pub base: u64,
    /// Inclusive limit.
    pub limit: u64,
    /// Devices that use it.
    pub scopes: Vec<DeviceScope>,
}

/// Parsed DMAR.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Dmar {
    /// Host address width (bits).
    pub host_address_width: u8,
    /// Platform supports interrupt remapping.
    pub interrupt_remapping: bool,
    /// Firmware asks the OS not to use x2APIC (ignored: Aetherion uses x2APIC whenever CPUID offers it).
    pub x2apic_opt_out: bool,
    /// DMA control opt-in (platform wants DMA protection kept on).
    pub dma_ctrl_opt_in: bool,
    /// Remapping units.
    pub units: Vec<Drhd>,
    /// Reserved memory regions.
    pub rmrrs: Vec<Rmrr>,
    /// Root-port ATS units, NUMA hints, namespace devices, SATC: counted only.
    pub other_structures: usize,
}

/// Parse a DMAR.
pub fn parse_dmar(bytes: &[u8]) -> Result<Dmar, ParseError> {
    expect(bytes, b"DMAR", 48)?;
    let flags = bytes[37];
    let mut d = Dmar {
        host_address_width: bytes[36].saturating_add(1),
        interrupt_remapping: flags & 1 != 0,
        x2apic_opt_out: flags & 2 != 0,
        dma_ctrl_opt_in: flags & 4 != 0,
        ..Dmar::default()
    };
    for (kind, s) in records(bytes, 48, true) {
        match (kind, s.len()) {
            (0, 16..) => d.units.push(Drhd {
                include_all: s[4] & 1 != 0,
                register_bytes: 4096u64 << (s[5] & 0xf),
                segment: u16_at(s, 6).unwrap_or(0),
                register_base: u64_at(s, 8).unwrap_or(0),
                scopes: parse_scopes(&s[16..]),
            }),
            (1, 24..) => d.rmrrs.push(Rmrr {
                segment: u16_at(s, 6).unwrap_or(0),
                base: u64_at(s, 8).unwrap_or(0),
                limit: u64_at(s, 16).unwrap_or(0),
                scopes: parse_scopes(&s[24..]),
            }),
            _ => d.other_structures += 1,
        }
    }
    Ok(d)
}

// ---------------------------------------------------------------------------
// IVRS (AMD-Vi)
// ---------------------------------------------------------------------------

/// A device-ID range behind an AMD IOMMU (inclusive).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeviceRange {
    /// First 16-bit device ID (bus << 8 | devfn).
    pub start: u16,
    /// Last device ID.
    pub end: u16,
}

impl DeviceRange {
    /// Whether `id` is inside.
    pub fn contains(&self, id: u16) -> bool {
        (self.start..=self.end).contains(&id)
    }
}

/// One AMD IOMMU (merged from all IVHD blocks with its base address).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ivhd {
    /// Highest IVHD type seen for it (0x10, 0x11, 0x40).
    pub block_type: u8,
    /// The IOMMU's own PCI device ID.
    pub device_id: u16,
    /// Offset of its capability block in config space.
    pub capability_offset: u16,
    /// MMIO base (physical).
    pub base: u64,
    /// PCI segment.
    pub segment: u16,
    /// IVHD flags.
    pub flags: u8,
    /// Extended feature register image (types 0x11/0x40), else 0.
    pub efr: u64,
    /// A type-1 "all devices" entry was present.
    pub all_devices: bool,
    /// Device-ID ranges it translates.
    pub ranges: Vec<DeviceRange>,
    /// ACPI namespace (HID) devices behind it (entry type 0xF0).
    pub acpi_devices: usize,
    /// Reserved/unknown fixed-size entries skipped.
    pub unknown_entries: usize,
    /// An entry of unknown length or overrunning the block ended the walk
    /// early (the devices listed before it are kept).
    pub truncated: bool,
}

impl Ivhd {
    /// Whether device `id` is behind this IOMMU.
    pub fn covers(&self, id: u16) -> bool {
        self.all_devices || self.ranges.iter().any(|r| r.contains(id))
    }
}

/// Which devices an IVMD block applies to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IvmdScope {
    /// Type 0x20: every device.
    All,
    /// Type 0x21: one device ID.
    Device(u16),
    /// Type 0x22: an inclusive device-ID range.
    Range(DeviceRange),
}

/// An IVMD (I/O virtualization memory definition) block: memory a device
/// needs identity-mapped (unity) or excluded from translation, the AMD
/// counterpart of an Intel RMRR. Aetherion keeps every device in default deny
/// and grants no unity mappings, so these are reported, never applied.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ivmd {
    /// Devices it applies to.
    pub scope: IvmdScope,
    /// Flags (bit 0 unity, 1 read, 2 write, 3 exclusion range).
    pub flags: u8,
    /// First physical address.
    pub start: u64,
    /// Length in bytes.
    pub length: u64,
}

impl Ivmd {
    /// A unity (identity) mapping is requested.
    pub fn unity(&self) -> bool {
        self.flags & 1 != 0
    }

    /// The range is excluded from translation.
    pub fn exclusion(&self) -> bool {
        self.flags & (1 << 3) != 0
    }

    /// Whether it is declared for device `id` (requester ID).
    pub fn applies_to(&self, id: u16) -> bool {
        match self.scope {
            IvmdScope::All => true,
            IvmdScope::Device(d) => d == id,
            IvmdScope::Range(r) => r.contains(id),
        }
    }

    /// Whether physical address `addr` is inside the range.
    pub fn contains(&self, addr: u64) -> bool {
        addr >= self.start && addr - self.start < self.length
    }
}

impl Ivrs {
    /// The IVMD block declared for device `source` that covers `address`:
    /// a blocked DMA request firmware said that device may make (Aetherion
    /// keeps default deny and applies none; such a fault is flagged
    /// `IVMD-covered`). The segment is not checked: the parsed IVMD carries
    /// none (segment 0).
    pub fn ivmd_for(&self, source: u16, address: u64) -> Option<&Ivmd> {
        self.memory.iter().find(|m| m.applies_to(source) && m.contains(address))
    }
}

/// Parsed IVRS.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Ivrs {
    /// IVinfo field.
    pub info: u32,
    /// IOMMUs, one per base address.
    pub units: Vec<Ivhd>,
    /// IVMD (memory definition) blocks.
    pub memory: Vec<Ivmd>,
    /// Blocks of a type this parser does not know (skipped by length).
    pub unknown_blocks: usize,
    /// A block header with an impossible length ended the walk early.
    pub truncated: bool,
}

fn ivhd_entries(mut b: &[u8], unit: &mut Ivhd) {
    let mut range_start: Option<u16> = None;
    while let Some(&kind) = b.first() {
        let len = match kind {
            0..=63 => 4,
            64..=127 => 8,
            0xF0 => 22 + usize::from(*b.get(21).unwrap_or(&0)),
            _ => {
                unit.truncated = true; // reserved variable-length entry: stop safely
                break;
            }
        };
        if b.len() < len {
            unit.truncated = true;
            break;
        }
        let id = u16_at(b, 1).unwrap_or(0);
        let one = |id: u16| DeviceRange { start: id, end: id };
        match kind {
            0 => {} // padding
            1 => unit.all_devices = true,
            2 | 0x46 => unit.ranges.push(one(id)),
            // Alias select: the device and the ID its requests carry.
            0x42 => {
                unit.ranges.push(one(id));
                unit.ranges.push(one(u16_at(b, 5).unwrap_or(id)));
            }
            3 | 0x47 => range_start = Some(id),
            0x43 => {
                range_start = Some(id);
                unit.ranges.push(one(u16_at(b, 5).unwrap_or(id)));
            }
            4 => {
                if let Some(start) = range_start.take()
                    && id >= start
                {
                    unit.ranges.push(DeviceRange { start, end: id });
                }
            }
            0x48 => {
                // Special device (IOAPIC/HPET): its device ID is at offset 5.
                unit.ranges.push(one(u16_at(b, 5).unwrap_or(0)));
            }
            0xF0 => unit.acpi_devices += 1,
            _ => unit.unknown_entries += 1,
        }
        b = &b[len..];
    }
}

/// Parse an IVRS. Never fails on odd firmware once the header is valid:
/// unknown blocks are skipped by their length, a broken one ends the walk
/// with `truncated`, and everything parsed before it is kept.
pub fn parse_ivrs(bytes: &[u8]) -> Result<Ivrs, ParseError> {
    expect(bytes, b"IVRS", 48)?;
    let mut ivrs = Ivrs { info: u32_at(bytes, 36).unwrap_or(0), ..Ivrs::default() };
    let mut off = 48;
    while off < bytes.len() {
        let kind = bytes[off];
        let len = usize::from(u16_at(bytes, off + 2).unwrap_or(0));
        if len < 4 || off + len > bytes.len() {
            ivrs.truncated = true;
            break;
        }
        let b = &bytes[off..off + len];
        match kind {
            0x10 | 0x11 | 0x40 if len >= 24 => {
                let entries_at = if kind == 0x10 { 24 } else { 40 };
                let mut unit = Ivhd {
                    block_type: kind,
                    device_id: u16_at(b, 4).unwrap_or(0),
                    capability_offset: u16_at(b, 6).unwrap_or(0),
                    base: u64_at(b, 8).unwrap_or(0),
                    segment: u16_at(b, 16).unwrap_or(0),
                    flags: b[1],
                    efr: if kind == 0x10 { 0 } else { u64_at(b, 24).unwrap_or(0) },
                    all_devices: false,
                    ranges: Vec::new(),
                    acpi_devices: 0,
                    unknown_entries: 0,
                    truncated: false,
                };
                if b.len() >= entries_at {
                    ivhd_entries(&b[entries_at..], &mut unit);
                }
                // Firmware describes each IOMMU once per IVHD type it
                // supports; keep one entry, preferring the newest type.
                match ivrs.units.iter_mut().find(|u| u.base == unit.base && u.segment == unit.segment) {
                    Some(old) if unit.block_type > old.block_type => *old = unit,
                    Some(_) => {}
                    None => ivrs.units.push(unit),
                }
            }
            0x20..=0x22 if len >= 32 => {
                let id = u16_at(b, 4).unwrap_or(0);
                let scope = match kind {
                    0x20 => IvmdScope::All,
                    0x21 => IvmdScope::Device(id),
                    _ => {
                        let end = u16_at(b, 6).unwrap_or(id);
                        IvmdScope::Range(DeviceRange { start: id.min(end), end: id.max(end) })
                    }
                };
                ivrs.memory.push(Ivmd {
                    scope,
                    flags: b[1],
                    start: u64_at(b, 16).unwrap_or(0),
                    length: u64_at(b, 24).unwrap_or(0),
                });
            }
            _ => ivrs.unknown_blocks += 1,
        }
        off += len;
    }
    Ok(ivrs)
}

// ---------------------------------------------------------------------------
// FADT, HPET
// ---------------------------------------------------------------------------

/// ACPI PM timer location.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PmTimerBlock {
    /// I/O port.
    pub port: u16,
    /// 32-bit counter (TMR_VAL_EXT), else 24-bit.
    pub width32: bool,
}

/// The FADT fields Aetherion uses.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Fadt {
    /// PM timer, if in I/O space.
    pub pm_timer: Option<PmTimerBlock>,
    /// IAPC_BOOT_ARCH flags (bit 0 legacy devices, bit 1 8042, bit 3 no MSI...).
    pub boot_arch: u16,
    /// FADT flags.
    pub flags: u32,
    /// HW_REDUCED_ACPI.
    pub hw_reduced: bool,
    /// CENTURY: CMOS RAM index of the RTC century register (0: none).
    pub century: u8,
}

impl Fadt {
    /// IAPC_BOOT_ARCH "MSI not supported".
    pub fn msi_unsupported(&self) -> bool {
        self.boot_arch & (1 << 3) != 0
    }

    /// IAPC_BOOT_ARCH "CMOS RTC not present" (ACPI 5.0+).
    pub fn rtc_absent(&self) -> bool {
        self.boot_arch & (1 << 5) != 0
    }

    /// The century register, if firmware names one.
    pub fn century_register(&self) -> Option<u8> {
        (self.century != 0).then_some(self.century)
    }

    /// RESET_REG_SUP: the FADT's reset register may be used.
    pub fn reset_register_supported(&self) -> bool {
        self.flags & (1 << 10) != 0
    }
}

/// The `\_S5_` sleep types (SLP_TYPa / SLP_TYPb, 3 bits each).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SleepType {
    /// For PM1a_CNT.
    pub a: u8,
    /// For PM1b_CNT.
    pub b: u8,
}

/// One AML integer at `b[at..]` (ZeroOp, OneOp, OnesOp, Byte/Word/DWord/QWord
/// prefixes) and its encoded length.
fn aml_integer(b: &[u8], at: usize) -> Option<(u64, usize)> {
    match *b.get(at)? {
        0x00 => Some((0, 1)),
        0x01 => Some((1, 1)),
        0xFF => Some((u64::MAX, 1)),
        0x0A => Some((u64::from(*b.get(at + 1)?), 2)),
        0x0B => Some((u64::from(u16_at(b, at + 1)?), 3)),
        0x0C => Some((u64::from(u32_at(b, at + 1)?), 5)),
        0x0E => Some((u64_at(b, at + 1)?, 9)),
        _ => None,
    }
}

/// Find the `\_S5_` package in a DSDT (or SSDT): `NameOp '_S5_' PackageOp
/// PkgLength NumElements SLP_TYPa SLP_TYPb ...`. The first well-formed match
/// wins; a lookalike byte sequence inside another object is skipped when its
/// package does not parse. Values are masked to the 3-bit field.
pub fn parse_s5(table: &[u8]) -> Option<SleepType> {
    let body = table.get(HEADER_LEN..)?;
    let mut from = 0;
    while let Some(rel) = body.get(from..)?.windows(4).position(|w| w == b"_S5_") {
        let at = from + rel;
        from = at + 1;
        // NameOp directly before the name, optionally with a root prefix.
        let named = at >= 1 && (body[at - 1] == 0x08 || (at >= 2 && body[at - 1] == b'\\' && body[at - 2] == 0x08));
        if !named || body.get(at + 4) != Some(&0x12) {
            continue;
        }
        let lead = *body.get(at + 5)?;
        let follow = usize::from(lead >> 6);
        let mut p = at + 6 + follow; // NumElements
        if body.get(p).is_none_or(|&n| n < 1) {
            continue;
        }
        p += 1;
        let Some((a, len)) = aml_integer(body, p) else { continue };
        let b = aml_integer(body, p + len).map_or(0, |(b, _)| b);
        return Some(SleepType { a: (a & 7) as u8, b: (b & 7) as u8 });
    }
    None
}

/// Parse a FADT (`FACP`).
pub fn parse_fadt(bytes: &[u8]) -> Result<Fadt, ParseError> {
    expect(bytes, b"FACP", 116)?;
    let flags = u32_at(bytes, 112).unwrap_or(0);
    let width32 = flags & (1 << 8) != 0;
    // X_PM_TMR_BLK (generic address, offset 208) takes precedence if it is
    // in system I/O space; else the 32-bit PM_TMR_BLK at offset 76.
    let x_port = (bytes.len() >= 220 && bytes[208] == 1)
        .then(|| u64_at(bytes, 212))
        .flatten()
        .filter(|&a| a != 0)
        .and_then(|a| u16::try_from(a).ok());
    let port = x_port.or_else(|| {
        let p = u32_at(bytes, 76)?;
        (p != 0 && u8_at(bytes, 91)? == 4).then(|| u16::try_from(p).ok()).flatten()
    });
    Ok(Fadt {
        pm_timer: port.map(|port| PmTimerBlock { port, width32 }),
        boot_arch: u16_at(bytes, 109).unwrap_or(0),
        flags,
        hw_reduced: flags & (1 << 20) != 0,
        century: u8_at(bytes, 108).unwrap_or(0),
    })
}

/// Parsed HPET table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Hpet {
    /// MMIO base.
    pub base: u64,
    /// HPET number.
    pub number: u8,
    /// Minimum clock tick in periodic mode.
    pub min_tick: u16,
}

/// Parse an HPET table.
pub fn parse_hpet(bytes: &[u8]) -> Result<Hpet, ParseError> {
    expect(bytes, b"HPET", 56)?;
    Ok(Hpet { base: u64_at(bytes, 44).unwrap_or(0), number: bytes[52], min_tick: u16_at(bytes, 53).unwrap_or(0) })
}

/// 4-character signature as text.
pub struct Sig(pub [u8; 4]);

impl fmt::Display for Sig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for &b in &self.0 {
            let c = if b.is_ascii_graphic() { b as char } else { '?' };
            fmt::Write::write_char(f, c)?;
        }
        Ok(())
    }
}

impl fmt::Debug for Sig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use alloc::vec;

    /// Build a table: header + `body`, with a correct length and checksum.
    pub(crate) fn table(sig: &[u8; 4], revision: u8, body: &[u8]) -> Vec<u8> {
        let mut t = vec![0u8; HEADER_LEN];
        t[0..4].copy_from_slice(sig);
        t[8] = revision;
        t[10..16].copy_from_slice(b"AETHER");
        t[16..24].copy_from_slice(b"TESTTBL ");
        t.extend_from_slice(body);
        let len = t.len() as u32;
        t[4..8].copy_from_slice(&len.to_le_bytes());
        let sum = t.iter().fold(0u8, |a, &b| a.wrapping_add(b));
        t[9] = 0u8.wrapping_sub(sum);
        t
    }

    fn le16(v: u16) -> [u8; 2] {
        v.to_le_bytes()
    }
    fn le32(v: u32) -> [u8; 4] {
        v.to_le_bytes()
    }
    fn le64(v: u64) -> [u8; 8] {
        v.to_le_bytes()
    }

    #[test]
    fn header_validation() {
        let mut t = table(b"TEST", 1, &[1, 2, 3]);
        assert_eq!(header(&t).map(|h| h.signature), Ok(*b"TEST"));
        t[37] ^= 1;
        assert_eq!(header(&t), Err(ParseError::BadChecksum));
        assert_eq!(header(&t[..20]), Err(ParseError::Truncated));
        let t = table(b"TEST", 1, &[0; 4]);
        assert_eq!(header(&t[..38]), Err(ParseError::BadLength));
        assert_eq!(parse_madt(&t), Err(ParseError::WrongSignature));
    }

    pub(crate) fn madt_body() -> Vec<u8> {
        let mut b = Vec::new();
        b.extend(le32(0xfee0_0000));
        b.extend(le32(1)); // PCAT_COMPAT
        // LAPIC uid 0 id 0 enabled; uid 1 id 2 disabled but online-capable
        b.extend([0, 8, 0, 0]);
        b.extend(le32(1));
        b.extend([0, 8, 1, 2]);
        b.extend(le32(2));
        // IOAPIC id 0 at 0xfec00000 gsi 0
        b.extend([1, 12, 0, 0]);
        b.extend(le32(0xfec0_0000));
        b.extend(le32(0));
        // ISO: ISA IRQ0 -> GSI 2
        b.extend([2, 10, 0, 0]);
        b.extend(le32(2));
        b.extend(le16(0));
        // LAPIC NMI all CPUs LINT1
        b.extend([4, 6, 0xff]);
        b.extend(le16(5));
        b.push(1);
        // x2APIC id 0x100 uid 7 enabled
        b.extend([9, 16, 0, 0]);
        b.extend(le32(0x100));
        b.extend(le32(1));
        b.extend(le32(7));
        // unknown type 0x7F
        b.extend([0x7f, 4, 0, 0]);
        b
    }

    #[test]
    fn madt_cpus_ioapics_overrides() {
        let m = parse_madt(&table(b"APIC", 5, &madt_body())).unwrap();
        assert!(m.pcat_compat);
        assert_eq!(m.local_apic_address, 0xfee0_0000);
        assert_eq!(m.cpus.len(), 3);
        assert_eq!(m.enabled_cpus().map(|c| c.apic_id).collect::<Vec<_>>(), [0, 0x100]);
        assert!(m.cpus[1].online_capable && !m.cpus[1].enabled);
        assert!(m.cpus[2].x2apic_entry && m.cpus[2].uid == 7);
        assert_eq!(m.ioapics, [IoApic { id: 0, address: 0xfec0_0000, gsi_base: 0 }]);
        assert_eq!(m.overrides[0].gsi, 2);
        assert_eq!(m.nmis[0], LocalNmi { uid: u32::MAX, lint: 1, flags: 5 });
        assert_eq!(m.unknown, 1);
    }

    #[test]
    fn madt_stops_at_malformed_entry() {
        let mut body = madt_body();
        body.extend([0, 0, 0, 0]); // zero-length entry: must not loop forever
        body.extend([0, 8, 9, 9, 1, 0, 0, 0]); // never reached
        let m = parse_madt(&table(b"APIC", 5, &body)).unwrap();
        assert_eq!(m.cpus.len(), 3);
        let mut overrun = madt_body();
        overrun.extend([1, 200, 0, 0]); // claims 200 bytes
        assert_eq!(parse_madt(&table(b"APIC", 5, &overrun)).unwrap().ioapics.len(), 1);
    }

    #[test]
    fn mcfg_windows() {
        let mut body = vec![0u8; 8];
        body.extend(le64(0xb000_0000));
        body.extend(le16(0));
        body.extend([0, 0xff]);
        body.extend(le32(0));
        body.extend(le64(0x4_0000_0000));
        body.extend(le16(1));
        body.extend([0x10, 0x1f]);
        body.extend(le32(0));
        body.extend(le64(0xdead_0000)); // end < start: dropped
        body.extend(le16(2));
        body.extend([5, 4]);
        body.extend(le32(0));
        let w = parse_mcfg(&table(b"MCFG", 1, &body)).unwrap();
        assert_eq!(w.len(), 2);
        assert_eq!((w[0].base, w[0].len()), (0xb000_0000, 256 << 20));
        assert_eq!((w[1].segment, w[1].first_bus_address()), (1, 0x4_0000_0000 + (0x10 << 20)));
    }

    pub(crate) fn dmar_body() -> Vec<u8> {
        let mut b = vec![38, 1]; // HAW 39, INTR_REMAP
        b.extend([0; 10]);
        // DRHD with explicit scope: endpoint 00:02.0 (GPU)
        b.extend(le16(0));
        b.extend(le16(16 + 8));
        b.extend([0, 0]);
        b.extend(le16(0));
        b.extend(le64(0xfed9_1000));
        b.extend([1, 8, 0, 0, 0, 0, 2, 0]);
        // DRHD include-all, size 1 (8 KiB)
        b.extend(le16(0));
        b.extend(le16(16 + 8));
        b.extend([1, 1]);
        b.extend(le16(0));
        b.extend(le64(0xfed9_0000));
        b.extend([3, 8, 0, 0, 2, 0xf0, 0x1f, 0]); // IOAPIC id 2 at f0:1f.0
        // RMRR for 00:14.0 (USB)
        b.extend(le16(1));
        b.extend(le16(24 + 8));
        b.extend([0, 0]);
        b.extend(le16(0));
        b.extend(le64(0x3e2e_0000));
        b.extend(le64(0x3e2f_ffff));
        b.extend([1, 8, 0, 0, 0, 0, 0x14, 0]);
        // ATSR (counted)
        b.extend(le16(2));
        b.extend(le16(8));
        b.extend([0; 4]);
        b
    }

    #[test]
    fn dmar_units_scopes_rmrr() {
        let d = parse_dmar(&table(b"DMAR", 1, &dmar_body())).unwrap();
        assert_eq!(d.host_address_width, 39);
        assert!(d.interrupt_remapping && !d.x2apic_opt_out);
        assert_eq!(d.units.len(), 2);
        assert!(!d.units[0].include_all && d.units[1].include_all);
        assert_eq!(
            d.units[0].scopes[0],
            DeviceScope { kind: ScopeKind::Endpoint, enumeration_id: 0, bus: 0, device: 2, function: 0, hops: 1 }
        );
        assert_eq!(d.units[1].register_bytes, 8192);
        assert_eq!(d.units[1].scopes[0].kind, ScopeKind::IoApic);
        assert_eq!((d.units[1].scopes[0].bus, d.units[1].scopes[0].device), (0xf0, 0x1f));
        assert_eq!(d.rmrrs[0].scopes[0].device, 0x14);
        assert_eq!(d.other_structures, 1);
    }

    pub(crate) fn ivrs_body(base: u64) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend(le32(0x0020_3041));
        b.extend([0; 8]);
        // IVHD 0x10: select 00:00.0, range 01:00.0..01:1f.7, IOAPIC special
        let entries10: Vec<u8> = [
            vec![2, 0x00, 0x00, 0],
            vec![3, 0x00, 0x01, 0],
            vec![4, 0xff, 0x01, 0],
            vec![0x48, 0, 0, 0, 0x21, 0xa0, 0x00, 1],
        ]
        .concat();
        b.extend([0x10, 0x51]);
        b.extend(le16(24 + entries10.len() as u16));
        b.extend(le16(0x0010)); // IOMMU at 00:02.0
        b.extend(le16(0x40));
        b.extend(le64(base));
        b.extend(le16(0));
        b.extend(le16(0));
        b.extend(le32(0));
        b.extend(&entries10);
        // IVHD 0x11 for the same IOMMU: "all devices"
        b.extend([0x11, 0x11]);
        b.extend(le16(40 + 4));
        b.extend(le16(0x0010));
        b.extend(le16(0x40));
        b.extend(le64(base));
        b.extend(le16(0));
        b.extend(le16(0));
        b.extend(le32(0));
        b.extend(le64(0x0000_0000_0000_0a5c));
        b.extend(le64(0));
        b.extend([1, 0, 0, 0]);
        // IVMD (counted)
        b.extend([0x20, 0, 32, 0]);
        b.extend([0; 28]);
        b
    }

    #[test]
    fn ivrs_dedups_units_and_reads_ranges() {
        let v = parse_ivrs(&table(b"IVRS", 2, &ivrs_body(0xfed8_0000))).unwrap();
        assert_eq!(v.units.len(), 1, "0x10 and 0x11 blocks describe one IOMMU");
        let u = &v.units[0];
        assert_eq!((u.block_type, u.base, u.device_id, u.efr), (0x11, 0xfed8_0000, 0x0010, 0xa5c));
        assert!(u.all_devices && u.covers(0x1234));
        assert_eq!(v.memory.len(), 1);
        assert_eq!(v.memory[0].scope, IvmdScope::All);
        assert!(!v.truncated && v.unknown_blocks == 0);

        // The type-0x10 block alone: explicit ranges only.
        let mut only10 = ivrs_body(0xfed8_0000);
        only10.truncate(12 + 24 + 20);
        let v = parse_ivrs(&table(b"IVRS", 2, &only10)).unwrap();
        let u = &v.units[0];
        assert!(!u.all_devices);
        assert!(u.covers(0x0000) && u.covers(0x0100) && u.covers(0x01ff) && u.covers(0x00a0));
        assert!(!u.covers(0x0008) && !u.covers(0x0200));
    }

    fn ivhd(kind: u8, base: u64, segment: u16, entries: &[u8]) -> Vec<u8> {
        let fixed = if kind == 0x10 { 24 } else { 40 };
        let mut b = vec![kind, 0];
        b.extend(le16((fixed + entries.len()) as u16));
        b.extend(le16(0x0002)); // IOMMU at 00:00.2
        b.extend(le16(0x40));
        b.extend(le64(base));
        b.extend(le16(segment));
        b.resize(fixed, 0);
        b.extend(entries);
        b
    }

    #[test]
    fn ivmd_covered_faults() {
        // The 9800X3D / B850 board's three exclusion ranges.
        let range = IvmdScope::Range(DeviceRange { start: 0x0000, end: 0x0fff });
        let ivrs = Ivrs {
            memory: [0x8a69_5000, 0x8a69_4000, 0x9566_3000]
                .map(|start| Ivmd { scope: range, flags: 0x08, start, length: 0x1000 })
                .to_vec(),
            ..Ivrs::default()
        };
        let nic = 0x0700; // 07:00.0
        assert_eq!(ivrs.ivmd_for(nic, 0x8a69_4ffc).map(|m| m.start), Some(0x8a69_4000));
        assert_eq!(ivrs.ivmd_for(nic, 0x9566_3000).map(|m| m.exclusion()), Some(true));
        assert!(ivrs.ivmd_for(nic, 0x9566_4000).is_none(), "one past the end");
        assert!(ivrs.ivmd_for(nic, 0x8a69_3fff).is_none());
        assert!(ivrs.ivmd_for(0x1000, 0x8a69_5000).is_none(), "bus 0x10 is outside 00:00.0..0f:1f.7");
        assert!(ivrs.ivmd_for(nic, 0).is_none(), "QEMU's amd-iommu reports every address as 0");
        let one = Ivmd { scope: IvmdScope::Device(0x0010), flags: 0b0111, start: 0x1000, length: 0x2000 };
        assert!(one.applies_to(0x0010) && !one.applies_to(0x0011));
        let all = Ivmd { scope: IvmdScope::All, flags: 1, start: u64::MAX - 0xfff, length: 0x1000 };
        assert!(all.applies_to(0xffff) && all.contains(u64::MAX) && !all.contains(0));
    }

    fn ivmd(kind: u8, flags: u8, id: u16, aux: u16, start: u64, len: u64) -> Vec<u8> {
        let mut b = vec![kind, flags];
        b.extend(le16(32));
        b.extend(le16(id));
        b.extend(le16(aux));
        b.extend([0; 8]);
        b.extend(le64(start));
        b.extend(le64(len));
        b
    }

    /// An EPYC-like IVRS: two IOMMUs on two segments (one described by
    /// 0x11 and 0x40 blocks), aliases, an ACPI HID device, padding and
    /// reserved entries, three kinds of IVMD and blocks of unknown type.
    #[test]
    fn ivrs_real_board_shapes() {
        let mut body = Vec::new();
        body.extend(le32(0x0020_3043));
        body.extend([0; 8]);
        let acpi_hid = [&[0xF0u8, 0xa0, 0, 0][..], b"AMDI0020", &[0; 8], &[0, 4], b"ID00"].concat();
        let e1: Vec<u8> = [
            &[0u8, 0, 0, 0][..],                      // padding
            &[0x42, 0x08, 0x01, 0, 0, 0x00, 0x02, 0], // alias select 01:01.0 -> 02:00.0
            &[0x43, 0x00, 0x03, 0, 0, 0x10, 0x03, 0], // alias range start 03:00.0 (alias 03:02.0)
            &[4, 0xff, 0x03, 0],                      // .. 03:1f.7
            &[7, 0, 0, 0],                            // reserved 4-byte entry
            &[0x50, 0, 0, 0, 0, 0, 0, 0],             // reserved 8-byte entry
            &acpi_hid,
            &[2, 0x00, 0x05, 0], // select 05:00.0
        ]
        .concat();
        body.extend(ivhd(0x11, 0xfd20_0000, 0, &e1));
        body.extend(ivhd(0x40, 0xfd20_0000, 0, &e1));
        body.extend(ivhd(0x10, 0xfd30_0000, 1, &[3, 0x00, 0x40, 0, 4, 0xff, 0x7f, 0]));
        body.extend(ivmd(0x21, 0b0111, 0x0010, 0, 0x9d00_0000, 0x10_0000));
        body.extend(ivmd(0x22, 0b1000, 0x0300, 0x0100, 0xa000_0000, 0x1000)); // reversed range
        body.extend(ivmd(0x20, 0b0001, 0, 0, 0xfe00_0000, 0x1000));
        body.extend([0x41, 0, 8, 0, 0, 0, 0, 0]); // unknown block type, skipped by length
        body.extend([0x99, 0, 12, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        let v = parse_ivrs(&table(b"IVRS", 2, &body)).unwrap();
        assert_eq!(v.units.len(), 2, "one per (base, segment)");
        let (a, b) = (&v.units[0], &v.units[1]);
        assert_eq!((a.block_type, a.segment, b.block_type, b.segment), (0x40, 0, 0x10, 1));
        assert!(!a.all_devices && !a.truncated);
        assert!(a.covers(0x0108) && a.covers(0x0200), "aliased device and its alias");
        assert!(a.covers(0x0300) && a.covers(0x03ff) && a.covers(0x0310) && a.covers(0x0500));
        assert!(!a.covers(0x0400) && !a.covers(0x0600));
        assert_eq!((a.acpi_devices, a.unknown_entries), (1, 2));
        assert!(b.covers(0x4000) && b.covers(0x7fff) && !b.covers(0x8000));
        assert_eq!(v.memory.len(), 3);
        assert_eq!(v.memory[0].scope, IvmdScope::Device(0x0010));
        assert!(v.memory[0].unity() && !v.memory[0].exclusion());
        assert_eq!(v.memory[1].scope, IvmdScope::Range(DeviceRange { start: 0x0100, end: 0x0300 }));
        assert!(v.memory[1].exclusion());
        assert_eq!((v.memory[2].start, v.memory[2].length), (0xfe00_0000, 0x1000));
        assert_eq!(v.unknown_blocks, 2);
        assert!(!v.truncated);
    }

    #[test]
    fn ivrs_truncation_keeps_what_parsed() {
        // An IVHD whose last entry overruns its block, an entry of reserved
        // variable length, then a block header claiming more bytes than exist.
        let mut body = Vec::new();
        body.extend(le32(0));
        body.extend([0; 8]);
        body.extend(ivhd(0x10, 0xfeb8_0000, 0, &[2, 0x08, 0, 0, 0x48, 0, 0]));
        body.extend(ivhd(0x10, 0xfeb9_0000, 0, &[2, 0x10, 0, 0, 0x80, 1, 2, 3]));
        body.extend([0x10, 0, 0xff, 0x7f]);
        let v = parse_ivrs(&table(b"IVRS", 2, &body)).unwrap();
        assert!(v.truncated);
        assert_eq!(v.units.len(), 2);
        assert!(v.units[0].truncated && v.units[0].covers(0x0008));
        assert!(v.units[1].truncated && v.units[1].covers(0x0010));
        // A zero-length block header cannot loop forever.
        let mut body = vec![0u8; 12];
        body.extend([0x10, 0, 0, 0]);
        assert!(parse_ivrs(&table(b"IVRS", 2, &body)).unwrap().truncated);
        // Header only: no units, nothing truncated.
        assert_eq!(parse_ivrs(&table(b"IVRS", 2, &[0; 12])).unwrap(), Ivrs::default());
    }

    #[test]
    fn fadt_pm_timer() {
        let mut body = vec![0u8; 276 - HEADER_LEN];
        let at = |o: usize| o - HEADER_LEN;
        body[at(76)..at(80)].copy_from_slice(&le32(0x608));
        body[at(91)] = 4;
        body[at(109)..at(111)].copy_from_slice(&le16(0b1000));
        body[at(112)..at(116)].copy_from_slice(&le32(1 << 8));
        let f = parse_fadt(&table(b"FACP", 6, &body)).unwrap();
        assert_eq!(f.pm_timer, Some(PmTimerBlock { port: 0x608, width32: true }));
        assert!(f.msi_unsupported());
        // X_PM_TMR_BLK in system I/O wins.
        body[at(208)] = 1;
        body[at(212)..at(220)].copy_from_slice(&le64(0x1808));
        let f = parse_fadt(&table(b"FACP", 6, &body)).unwrap();
        assert_eq!(f.pm_timer.map(|p| p.port), Some(0x1808));
        // No timer at all.
        let f = parse_fadt(&table(b"FACP", 6, &[0u8; 116 - HEADER_LEN])).unwrap();
        assert_eq!(f.pm_timer, None);
        assert_eq!((f.century_register(), f.rtc_absent()), (None, false));
        // Century register and "CMOS RTC not present".
        body[at(108)] = 0x32;
        body[at(109)..at(111)].copy_from_slice(&le16(1 << 5));
        let f = parse_fadt(&table(b"FACP", 6, &body)).unwrap();
        assert_eq!((f.century_register(), f.rtc_absent()), (Some(0x32), true));
        assert!(!f.reset_register_supported());
        body[at(112)..at(116)].copy_from_slice(&le32(1 << 10));
        assert!(parse_fadt(&table(b"FACP", 6, &body)).unwrap().reset_register_supported());
    }

    #[test]
    fn s5_sleep_types_from_aml() {
        // Inside a Scope (\_SB_): Name (_S5, Package (0x04) { 0x05, 0x05, 0, 0 }).
        let mut body = vec![0x10, 0x05, b'\\', b'_', b'S', b'B', b'_'];
        body.extend([0x08, b'_', b'S', b'5', b'_', 0x12, 0x08, 0x04, 0x0A, 0x05, 0x0A, 0x05, 0x00, 0x00]);
        assert_eq!(parse_s5(&table(b"DSDT", 2, &body)), Some(SleepType { a: 5, b: 5 }));
        // Root-prefixed name, Zero/One ops, a two-byte PkgLength.
        let body = [0x08, b'\\', b'_', b'S', b'5', b'_', 0x12, 0x40, 0x00, 0x02, 0x01, 0x00];
        assert_eq!(parse_s5(&table(b"DSDT", 2, &body)), Some(SleepType { a: 1, b: 0 }));
        // A lookalike that is not a package is skipped for the real one.
        let mut body = vec![b'_', b'S', b'5', b'_', 0x70];
        body.extend([0x08, b'_', b'S', b'5', b'_', 0x12, 0x06, 0x02, 0x0A, 0x07, 0x0A, 0x0F]);
        assert_eq!(parse_s5(&table(b"DSDT", 2, &body)), Some(SleepType { a: 7, b: 7 }));
        // Missing or truncated.
        assert_eq!(parse_s5(&table(b"DSDT", 2, &[0x08, b'_', b'S', b'5', b'_', 0x12])), None);
        assert_eq!(parse_s5(&table(b"DSDT", 2, &[1, 2, 3])), None);
        assert_eq!(parse_s5(&[0; 8]), None);
    }

    #[test]
    fn hpet_table() {
        let mut body = vec![0u8; 56 - HEADER_LEN];
        body[44 - HEADER_LEN..52 - HEADER_LEN].copy_from_slice(&le64(0xfed0_0000));
        assert_eq!(parse_hpet(&table(b"HPET", 1, &body)).unwrap().base, 0xfed0_0000);
    }
}
