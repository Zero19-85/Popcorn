//! `/sys` and the CPU part of `/proc/cpuinfo`: a read-only, Linux-compatible
//! view of the hardware the kernel enumerated.
//!
//! The kernel hands the personality one [`Inventory`] after its drivers
//! attached ([`Linux::set_inventory`]; NICs follow when the mesh attaches,
//! [`Linux::set_nics`]). Opening a node formats it from that snapshot under
//! the personality lock, without any kernel mutex. Two kinds of node are
//! not plain snapshot text:
//!
//! * a NIC's `operstate` and `speed` are read live, as one host job each
//!   (`NIC_INFO` through the personality's own mesh capability);
//! * an NVMe controller's `serial` identifies the machine, so only a
//!   process that may write the volume reads it (others: `EACCES`);
//! * `bus/usb/devices` follows hot plug: it is formatted from the kernel's
//!   current USB snapshot ([`Host::usb`], a cheap copy taken under the
//!   personality lock), not from the boot-time inventory.
//!
//! Layout (files 0444, directories 0555, everything read-only; a write open
//! is `EACCES`):
//!
//! ```text
//! devices/system/cpu/{online,possible,present,kernel_max}
//! devices/system/cpu/cpuN/topology/{core_id,physical_package_id,thread_siblings_list,
//!                                   core_cpus_list,core_siblings_list,package_cpus_list}
//! devices/system/cpu/cpuN/cache/indexM/{level,type,size,shared_cpu_list,
//!                                       coherency_line_size,ways_of_associativity}
//! bus/pci/devices/DDDD:BB:DD.F/{vendor,device,class,revision,subsystem_vendor,subsystem_device}
//! class/nvme/nvmeN/{model,serial,firmware_rev}      block/nvmeNnM/size (512-byte sectors)
//! class/drm/card0/{dev,device -> ../../../bus/pci/devices/...}   (no link for the GOP)
//! class/drm/card0-<connector>/{modes,status}
//! class/net/ethN/{address,operstate,speed,mtu}
//! class/input/eventN/{dev,device/name}
//! bus/usb/devices/usbB/                                   a root hub (one USB2 + one USB3 per xHCI)
//! bus/usb/devices/B-P[.P...]/{idVendor,idProduct,bcdDevice,bDeviceClass,bDeviceSubClass,
//!     bDeviceProtocol,bMaxPacketSize0,bNumConfigurations,bConfigurationValue,bNumInterfaces,
//!     bmAttributes,bMaxPower,speed,busnum,devnum,devpath,version,maxchild,[manufacturer],[product]}
//! bus/usb/devices/B-P[.P...]:C.I/{bInterfaceNumber,bAlternateSetting,bNumEndpoints,
//!     bInterfaceClass,bInterfaceSubClass,bInterfaceProtocol}   (also inside the device directory)
//! kernel/{osrelease,personality}
//! ```
//!
//! Directories are plain directories except `class/drm/card0/device`, the
//! one link (followed when a path goes through it). Regular files report
//! a size of 4096, as sysfs attributes do. USB entries are directories, not
//! Linux's links into `devices/pci*/usbB/...` (there is no such tree); a
//! device has no `serial` (it would identify the machine), and `manufacturer`
//! / `product` exist only when the device has those strings, as on Linux.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use core::fmt::Write;

use crate::errno::*;
use crate::jobs::{HostJob, HostVal};
use crate::linux::{Host, Id, Linux};
use crate::mm::UserSpace;
use crate::procfs::{Opened, RELEASE, ino};
use crate::vfs::{Dirent, Kind};

/// What the kernel enumerated.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Inventory {
    /// The boot CPU's identification (every CPU reports it).
    pub cpu: Option<CpuIdent>,
    /// TSC frequency in kHz (`cpu MHz`; 0 = unknown).
    pub tsc_khz: u64,
    /// Per-CPU placement and caches, by logical index.
    pub cpus: Vec<CpuNode>,
    /// PCI functions, in address order.
    pub pci: Vec<PciFunction>,
    /// Attached NVMe controllers (`nvme0`, `nvme1`, ...).
    pub nvme: Vec<NvmeController>,
    /// The boot GPU (`card0`), if one is up.
    pub gpu: Option<GpuCard>,
    /// NICs (`eth0`, `eth1`, ... in mesh order).
    pub nics: Vec<Nic>,
}

/// CPU identification from CPUID.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CpuIdent {
    /// Leaf 0 vendor (`AuthenticAMD`, `GenuineIntel`, ...).
    pub vendor: String,
    /// Display family (base + extended).
    pub family: u32,
    /// Display model (extended model folded in for families 6 and 15+).
    pub model: u32,
    /// Stepping.
    pub stepping: u32,
    /// Brand string, trimmed (`model name`).
    pub brand: String,
    /// Highest basic leaf (`cpuid level`).
    pub level: u32,
    /// Feature flags, Linux names, only those Ring 3 can use.
    pub flags: Vec<&'static str>,
    /// `CLFLUSH` line size in bytes.
    pub clflush: u32,
    /// Physical / linear address bits.
    pub address_bits: (u8, u8),
}

/// One logical CPU.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CpuNode {
    /// APIC ID.
    pub apic_id: u32,
    /// Package (`physical id`).
    pub package: u32,
    /// Core (`core id`).
    pub core: u32,
    /// CPUs of this core, itself included (ascending).
    pub thread_siblings: Vec<u32>,
    /// CPUs of this package (ascending).
    pub package_cpus: Vec<u32>,
    /// Caches in CPUID order (`index0`, `index1`, ...).
    pub caches: Vec<CacheNode>,
}

/// Cache type.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CacheType {
    /// Data cache.
    Data,
    /// Instruction cache.
    Instruction,
    /// Unified cache.
    Unified,
}

/// One cache as one CPU sees it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CacheNode {
    /// 1, 2, 3.
    pub level: u8,
    /// Data / instruction / unified.
    pub kind: CacheType,
    /// Bytes.
    pub size: u64,
    /// Line size in bytes.
    pub line: u32,
    /// Associativity.
    pub ways: u32,
    /// CPUs sharing this instance, itself included (ascending).
    pub shared: Vec<u32>,
}

/// A PCI function.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PciFunction {
    /// Segment, bus, device, function.
    pub addr: (u16, u8, u8, u8),
    /// Vendor ID.
    pub vendor: u16,
    /// Device ID.
    pub device: u16,
    /// Class code: base << 16 | subclass << 8 | programming interface.
    pub class: u32,
    /// Revision.
    pub revision: u8,
    /// Subsystem vendor ID (0 for bridges).
    pub subsystem_vendor: u16,
    /// Subsystem ID (0 for bridges).
    pub subsystem_device: u16,
}

impl PciFunction {
    /// `DDDD:BB:DD.F`.
    pub fn name(&self) -> String {
        pci_name(self.addr)
    }
}

/// `DDDD:BB:DD.F` of a PCI address.
pub fn pci_name((s, b, d, f): (u16, u8, u8, u8)) -> String {
    format!("{s:04x}:{b:02x}:{d:02x}.{f:x}")
}

/// An NVMe controller and its attached namespaces.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NvmeController {
    /// Identify Controller model, serial and firmware revision (trimmed).
    pub model: String,
    /// Serial number (gated: volume writers only).
    pub serial: String,
    /// Firmware revision.
    pub firmware: String,
    /// (namespace ID, size in 512-byte sectors).
    pub namespaces: Vec<(u32, u64)>,
}

/// The boot GPU.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GpuCard {
    /// Its PCI function (`None`: the GOP framebuffer, no device).
    pub pci: Option<(u16, u8, u8, u8)>,
    /// Connectors: (name such as `Virtual-1`, connected, modes `WxH`).
    pub connectors: Vec<(String, bool, Vec<String>)>,
}

/// The USB devices the kernel enumerated, as of the last change (hot plug
/// replaces the whole snapshot).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UsbTree {
    /// Root hubs, by bus number.
    pub buses: Vec<UsbBus>,
    /// Devices on root ports and behind hubs.
    pub devices: Vec<UsbDevice>,
}

/// USB signalling rate.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum UsbSpeed {
    /// Not reported.
    #[default]
    Unknown,
    /// 1.5 Mb/s.
    Low,
    /// 12 Mb/s.
    Full,
    /// 480 Mb/s.
    High,
    /// 5 Gb/s.
    Super,
    /// 10 Gb/s.
    SuperPlus,
}

impl UsbSpeed {
    /// Linux's `speed` attribute (Mb/s).
    pub const fn linux(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::Low => "1.5",
            Self::Full => "12",
            Self::High => "480",
            Self::Super => "5000",
            Self::SuperPlus => "10000",
        }
    }
}

/// A root hub: Linux registers one USB2 and one USB3 bus per xHCI, in
/// controller order (bus `2n + 1` and `2n + 2` for the n-th controller).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UsbBus {
    /// Bus number (1-based).
    pub busnum: u8,
    /// The SuperSpeed root hub (else USB 2.0).
    pub usb3: bool,
    /// Its rate (`High`, `Super` or `SuperPlus`).
    pub speed: UsbSpeed,
    /// Root ports on this bus.
    pub ports: u8,
}

/// A USB interface (alternate setting 0).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UsbInterface {
    /// bInterfaceNumber.
    pub number: u8,
    /// bNumEndpoints.
    pub endpoints: u8,
    /// bInterfaceClass.
    pub class: u8,
    /// bInterfaceSubClass.
    pub subclass: u8,
    /// bInterfaceProtocol.
    pub protocol: u8,
}

/// A USB device, as its descriptors describe it (never its serial number).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UsbDevice {
    /// Its bus.
    pub busnum: u8,
    /// Root-hub port, then each hub port below it (`[3, 2]` is `B-3.2`).
    pub path: Vec<u8>,
    /// Device number on the bus (Linux's `devnum`).
    pub devnum: u8,
    /// Rate.
    pub speed: UsbSpeed,
    /// idVendor.
    pub vendor: u16,
    /// idProduct.
    pub product: u16,
    /// bcdDevice.
    pub release: u16,
    /// bcdUSB.
    pub usb: u16,
    /// bDeviceClass.
    pub class: u8,
    /// bDeviceSubClass.
    pub subclass: u8,
    /// bDeviceProtocol.
    pub protocol: u8,
    /// bMaxPacketSize0.
    pub max_packet0: u8,
    /// bNumConfigurations.
    pub configurations: u8,
    /// The configuration's bConfigurationValue (0: its descriptor was not
    /// read; no interfaces are listed then).
    pub config: u8,
    /// Its bmAttributes.
    pub attributes: u8,
    /// Its bMaxPower in mA.
    pub max_power_ma: u32,
    /// A hub's ports (`maxchild`; 0 for other devices).
    pub maxchild: u8,
    /// Manufacturer string.
    pub manufacturer: Option<String>,
    /// Product string.
    pub product_name: Option<String>,
    /// Interfaces of the configuration.
    pub interfaces: Vec<UsbInterface>,
}

impl UsbDevice {
    /// `devpath`: the port path below the root hub (`3.2`; a root hub's
    /// is `0`).
    pub fn devpath(&self) -> String {
        if self.path.is_empty() {
            return "0".into();
        }
        let mut s = String::new();
        for (i, p) in self.path.iter().enumerate() {
            if i > 0 {
                s.push('.');
            }
            let _ = write!(s, "{p}");
        }
        s
    }

    /// Its directory name, `B-P[.P...]` (a root hub's `usbB`).
    pub fn name(&self) -> String {
        if self.path.is_empty() {
            return format!("usb{}", self.busnum);
        }
        format!("{}-{}", self.busnum, self.devpath())
    }

    /// The directory name of interface `i`: `B-P[.P...]:C.I` (a root
    /// hub's `B-0:1.0`).
    pub fn interface_name(&self, i: &UsbInterface) -> String {
        format!("{}-{}:{}.{}", self.busnum, self.devpath(), self.config, i.number)
    }

    /// Interfaces listed (none unless the configuration was read).
    fn listed(&self) -> &[UsbInterface] {
        if self.config == 0 { &[] } else { &self.interfaces }
    }
}

impl UsbBus {
    /// The root hub as a device: Linux's `usbB` (vendor 1d6b, the Linux
    /// Foundation; product 2 / 3), devnum 1, devpath 0, one hub interface.
    fn as_device(&self) -> UsbDevice {
        UsbDevice {
            busnum: self.busnum,
            path: Vec::new(),
            devnum: 1,
            speed: self.speed,
            vendor: 0x1d6b,
            product: if self.usb3 { 3 } else { 2 },
            release: ROOT_HUB_RELEASE,
            usb: match (self.usb3, self.speed) {
                (true, UsbSpeed::SuperPlus) => 0x0310,
                (true, _) => 0x0300,
                _ => 0x0200,
            },
            class: 9,
            subclass: 0,
            protocol: if self.usb3 { 3 } else { 1 },
            max_packet0: if self.usb3 { 9 } else { 64 },
            configurations: 1,
            config: 1,
            attributes: 0xe0,
            max_power_ma: 0,
            maxchild: self.ports,
            manufacturer: Some(format!("Aetherion {RELEASE} xhci-hcd")),
            product_name: Some("xHCI Host Controller".into()),
            interfaces: vec![UsbInterface { number: 0, endpoints: 1, class: 9, subclass: 0, protocol: 0 }],
        }
    }
}

/// A root hub's `bcdDevice`: the release's major.minor (`6.6` -> `0606`),
/// as Linux reports its own version there.
const ROOT_HUB_RELEASE: u16 = 0x0606;

/// A NIC (link state is read live).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Nic {
    /// MAC address.
    pub mac: [u8; 6],
    /// IP MTU.
    pub mtu: u32,
}

// ---------------------------------------------------------------------------
// CPUID decoding
// ---------------------------------------------------------------------------

/// Linux flag names by (leaf, subleaf, register 0..4 = EAX..EDX, bit).
const FLAGS: &[(u32, u32, usize, u32, &str)] = &[
    (1, 0, 3, 0, "fpu"),
    (1, 0, 3, 1, "vme"),
    (1, 0, 3, 2, "de"),
    (1, 0, 3, 3, "pse"),
    (1, 0, 3, 4, "tsc"),
    (1, 0, 3, 5, "msr"),
    (1, 0, 3, 6, "pae"),
    (1, 0, 3, 7, "mce"),
    (1, 0, 3, 8, "cx8"),
    (1, 0, 3, 9, "apic"),
    (1, 0, 3, 11, "sep"),
    (1, 0, 3, 12, "mtrr"),
    (1, 0, 3, 13, "pge"),
    (1, 0, 3, 14, "mca"),
    (1, 0, 3, 15, "cmov"),
    (1, 0, 3, 16, "pat"),
    (1, 0, 3, 17, "pse36"),
    (1, 0, 3, 19, "clflush"),
    (1, 0, 3, 21, "dts"),
    (1, 0, 3, 22, "acpi"),
    (1, 0, 3, 23, "mmx"),
    (1, 0, 3, 24, "fxsr"),
    (1, 0, 3, 25, "sse"),
    (1, 0, 3, 26, "sse2"),
    (1, 0, 3, 27, "ss"),
    (1, 0, 3, 28, "ht"),
    (1, 0, 3, 29, "tm"),
    (1, 0, 3, 31, "pbe"),
    (0x8000_0001, 0, 3, 11, "syscall"),
    (0x8000_0001, 0, 3, 20, "nx"),
    (0x8000_0001, 0, 3, 22, "mmxext"),
    (0x8000_0001, 0, 3, 25, "fxsr_opt"),
    (0x8000_0001, 0, 3, 26, "pdpe1gb"),
    (0x8000_0001, 0, 3, 27, "rdtscp"),
    (0x8000_0001, 0, 3, 29, "lm"),
    (0x8000_0007, 0, 3, 8, "constant_tsc"),
    (0x8000_0007, 0, 3, 8, "nonstop_tsc"),
    (1, 0, 2, 0, "pni"),
    (1, 0, 2, 1, "pclmulqdq"),
    (1, 0, 2, 2, "dtes64"),
    (1, 0, 2, 3, "monitor"),
    (1, 0, 2, 4, "ds_cpl"),
    (1, 0, 2, 5, "vmx"),
    (1, 0, 2, 6, "smx"),
    (1, 0, 2, 7, "est"),
    (1, 0, 2, 8, "tm2"),
    (1, 0, 2, 9, "ssse3"),
    (1, 0, 2, 10, "cid"),
    (1, 0, 2, 11, "sdbg"),
    (1, 0, 2, 12, "fma"),
    (1, 0, 2, 13, "cx16"),
    (1, 0, 2, 14, "xtpr"),
    (1, 0, 2, 15, "pdcm"),
    (1, 0, 2, 17, "pcid"),
    (1, 0, 2, 18, "dca"),
    (1, 0, 2, 19, "sse4_1"),
    (1, 0, 2, 20, "sse4_2"),
    (1, 0, 2, 21, "x2apic"),
    (1, 0, 2, 22, "movbe"),
    (1, 0, 2, 23, "popcnt"),
    (1, 0, 2, 24, "tsc_deadline_timer"),
    (1, 0, 2, 25, "aes"),
    (1, 0, 2, 26, "xsave"),
    (1, 0, 2, 27, "osxsave"),
    (1, 0, 2, 28, "avx"),
    (1, 0, 2, 29, "f16c"),
    (1, 0, 2, 30, "rdrand"),
    (1, 0, 2, 31, "hypervisor"),
    (0x8000_0001, 0, 2, 0, "lahf_lm"),
    (0x8000_0001, 0, 2, 1, "cmp_legacy"),
    (0x8000_0001, 0, 2, 2, "svm"),
    (0x8000_0001, 0, 2, 3, "extapic"),
    (0x8000_0001, 0, 2, 4, "cr8_legacy"),
    (0x8000_0001, 0, 2, 5, "abm"),
    (0x8000_0001, 0, 2, 6, "sse4a"),
    (0x8000_0001, 0, 2, 7, "misalignsse"),
    (0x8000_0001, 0, 2, 8, "3dnowprefetch"),
    (0x8000_0001, 0, 2, 9, "osvw"),
    (0x8000_0001, 0, 2, 10, "ibs"),
    (0x8000_0001, 0, 2, 11, "xop"),
    (0x8000_0001, 0, 2, 12, "skinit"),
    (0x8000_0001, 0, 2, 13, "wdt"),
    (0x8000_0001, 0, 2, 15, "lwp"),
    (0x8000_0001, 0, 2, 16, "fma4"),
    (0x8000_0001, 0, 2, 17, "tce"),
    (0x8000_0001, 0, 2, 19, "nodeid_msr"),
    (0x8000_0001, 0, 2, 21, "tbm"),
    (0x8000_0001, 0, 2, 22, "topoext"),
    (0x8000_0001, 0, 2, 23, "perfctr_core"),
    (0x8000_0001, 0, 2, 24, "perfctr_nb"),
    (0x8000_0001, 0, 2, 26, "bpext"),
    (0x8000_0001, 0, 2, 27, "ptsc"),
    (0x8000_0001, 0, 2, 28, "perfctr_llc"),
    (0x8000_0001, 0, 2, 29, "mwaitx"),
    (7, 0, 1, 0, "fsgsbase"),
    (7, 0, 1, 1, "tsc_adjust"),
    (7, 0, 1, 3, "bmi1"),
    (7, 0, 1, 4, "hle"),
    (7, 0, 1, 5, "avx2"),
    (7, 0, 1, 7, "smep"),
    (7, 0, 1, 8, "bmi2"),
    (7, 0, 1, 9, "erms"),
    (7, 0, 1, 10, "invpcid"),
    (7, 0, 1, 11, "rtm"),
    (7, 0, 1, 16, "avx512f"),
    (7, 0, 1, 17, "avx512dq"),
    (7, 0, 1, 18, "rdseed"),
    (7, 0, 1, 19, "adx"),
    (7, 0, 1, 20, "smap"),
    (7, 0, 1, 21, "avx512ifma"),
    (7, 0, 1, 23, "clflushopt"),
    (7, 0, 1, 24, "clwb"),
    (7, 0, 1, 28, "avx512cd"),
    (7, 0, 1, 29, "sha_ni"),
    (7, 0, 1, 30, "avx512bw"),
    (7, 0, 1, 31, "avx512vl"),
    (7, 0, 2, 1, "avx512vbmi"),
    (7, 0, 2, 2, "umip"),
    (7, 0, 2, 3, "pku"),
    (7, 0, 2, 4, "ospke"),
    (7, 0, 2, 6, "avx512_vbmi2"),
    (7, 0, 2, 8, "gfni"),
    (7, 0, 2, 9, "vaes"),
    (7, 0, 2, 10, "vpclmulqdq"),
    (7, 0, 2, 11, "avx512_vnni"),
    (7, 0, 2, 12, "avx512_bitalg"),
    (7, 0, 2, 14, "avx512_vpopcntdq"),
    (7, 0, 2, 16, "la57"),
    (7, 0, 2, 22, "rdpid"),
    (7, 0, 2, 25, "cldemote"),
    (7, 0, 2, 27, "movdiri"),
    (7, 0, 2, 28, "movdir64b"),
    (7, 0, 3, 4, "fsrm"),
    (7, 0, 3, 8, "avx512_vp2intersect"),
    (7, 0, 3, 10, "md_clear"),
    (7, 0, 3, 14, "serialize"),
    (7, 0, 3, 28, "flush_l1d"),
    (7, 0, 3, 29, "arch_capabilities"),
    (7, 1, 0, 4, "avx_vnni"),
    (7, 1, 0, 5, "avx512_bf16"),
];

/// Flags the CPU may have but Aetherion does not enable for Ring 3, so they
/// are never reported (as Linux drops them when XSAVE is off). User state
/// is saved with FXSAVE only (CR4.OSXSAVE is never set): every VEX/EVEX
/// instruction would raise #UD. CR4.FSGSBASE and CR4.PKE stay clear.
const MASKED: &[&str] = &[
    "xsave",
    "osxsave",
    "avx",
    "f16c",
    "fma",
    "fma4",
    "xop",
    "avx2",
    "vaes",
    "vpclmulqdq",
    "avx_vnni",
    "fsgsbase",
    "pku",
    "ospke",
];

/// Whether `flag` is an AVX-512 flag (all need XSAVE-enabled ZMM state).
fn avx512(flag: &str) -> bool {
    flag.starts_with("avx512")
}

/// Decode CPUID (`cpuid(leaf, subleaf) -> [eax, ebx, ecx, edx]`).
pub fn identify(cpuid: impl Fn(u32, u32) -> [u32; 4]) -> CpuIdent {
    let l0 = cpuid(0, 0);
    let level = l0[0];
    let mut vendor = Vec::with_capacity(12);
    for r in [l0[1], l0[3], l0[2]] {
        vendor.extend_from_slice(&r.to_le_bytes());
    }
    let vendor = printable(&vendor);
    let max_ext = cpuid(0x8000_0000, 0)[0];
    let have = |leaf: u32| if leaf >= 0x8000_0000 { leaf <= max_ext } else { leaf <= level };
    let l1 = if have(1) { cpuid(1, 0) } else { [0; 4] };
    let sig = l1[0];
    let base_family = (sig >> 8) & 0xf;
    let family = if base_family == 0xf { base_family + ((sig >> 20) & 0xff) } else { base_family };
    let model = ((sig >> 4) & 0xf) | if family >= 6 { ((sig >> 16) & 0xf) << 4 } else { 0 };
    let stepping = sig & 0xf;
    let brand = if have(0x8000_0004) {
        let mut b = Vec::with_capacity(48);
        for leaf in 0x8000_0002u32..=0x8000_0004 {
            for r in cpuid(leaf, 0) {
                b.extend_from_slice(&r.to_le_bytes());
            }
        }
        printable(&b)
    } else {
        String::new()
    };
    let mut flags: Vec<&'static str> = Vec::new();
    for &(leaf, sub, reg, bit, name) in FLAGS {
        if !have(leaf) || (leaf == 7 && sub > 0 && cpuid(7, 0)[0] < sub) {
            continue;
        }
        if cpuid(leaf, sub)[reg] & (1 << bit) != 0 && !MASKED.contains(&name) && !avx512(name) {
            flags.push(name);
        }
    }
    let clflush = ((l1[1] >> 8) & 0xff) * 8;
    let bits = if have(0x8000_0008) { cpuid(0x8000_0008, 0)[0] } else { 0 };
    CpuIdent {
        vendor,
        family,
        model,
        stepping,
        brand,
        level,
        flags,
        clflush,
        address_bits: (bits as u8, (bits >> 8) as u8),
    }
}

/// Bytes as text: non-printable bytes become spaces, then trimmed (as the
/// frame's `brand_string`, and Linux, which strips Intel's leading spaces).
fn printable(b: &[u8]) -> String {
    let s: String = b.iter().map(|&c| if (0x20..0x7f).contains(&c) { c as char } else { ' ' }).collect();
    s.trim().to_string()
}

/// A CPU list in Linux's `cpulist` format (`0-3,8-11`).
pub fn cpu_list(cpus: &[u32]) -> String {
    let mut v = cpus.to_vec();
    v.sort_unstable();
    v.dedup();
    let mut out = String::new();
    let mut i = 0;
    while i < v.len() {
        let mut j = i;
        while j + 1 < v.len() && v[j + 1] == v[j] + 1 {
            j += 1;
        }
        if !out.is_empty() {
            out.push(',');
        }
        if j > i {
            let _ = write!(out, "{}-{}", v[i], v[j]);
        } else {
            let _ = write!(out, "{}", v[i]);
        }
        i = j + 1;
    }
    out
}

/// `/proc/cpuinfo`, one block per online CPU.
pub fn cpuinfo(hw: &Inventory, online: usize) -> String {
    let mut s = String::new();
    let Some(id) = &hw.cpu else {
        for i in 0..online {
            let _ = write!(
                s,
                "processor\t: {i}\nvendor_id\t: Aetherion\nmodel name\t: x86-64-v3\nflags\t\t: fpu sse sse2 popcnt lzcnt bmi1 bmi2 movbe\n\n"
            );
        }
        return s;
    };
    let amd = id.vendor == "AuthenticAMD" || id.vendor == "HygonGenuine";
    let flags = id.flags.join(" ");
    for i in 0..online {
        let node = hw.cpus.get(i);
        let _ = write!(
            s,
            "processor\t: {i}\nvendor_id\t: {}\ncpu family\t: {}\nmodel\t\t: {}\nmodel name\t: {}\nstepping\t: {}\n",
            id.vendor, id.family, id.model, id.brand, id.stepping
        );
        if hw.tsc_khz > 0 {
            let _ = writeln!(s, "cpu MHz\t\t: {}.{:03}", hw.tsc_khz / 1000, hw.tsc_khz % 1000);
        }
        if let Some(n) = node {
            // Linux: the L2 on AMD, the last level elsewhere.
            let cache = if amd {
                n.caches.iter().find(|c| c.level == 2 && c.kind != CacheType::Instruction)
            } else {
                n.caches.iter().filter(|c| c.kind != CacheType::Instruction).max_by_key(|c| c.level)
            };
            if let Some(c) = cache {
                let _ = writeln!(s, "cache size\t: {} KB", c.size / 1024);
            }
            let cores = {
                let mut v: Vec<u32> = hw.cpus.iter().filter(|m| m.package == n.package).map(|m| m.core).collect();
                v.sort_unstable();
                v.dedup();
                v.len()
            };
            let _ = write!(
                s,
                "physical id\t: {}\nsiblings\t: {}\ncore id\t\t: {}\ncpu cores\t: {}\napicid\t\t: {}\ninitial apicid\t: {}\n",
                n.package,
                n.package_cpus.len(),
                n.core,
                cores,
                n.apic_id,
                n.apic_id
            );
        }
        let _ = write!(
            s,
            "fpu\t\t: yes\nfpu_exception\t: yes\ncpuid level\t: {}\nwp\t\t: yes\nflags\t\t: {}\n",
            id.level, flags
        );
        if hw.tsc_khz > 0 {
            let b = hw.tsc_khz * 2;
            let _ = writeln!(s, "bogomips\t: {}.{:02}", b / 1000, (b % 1000) / 10);
        }
        let _ = write!(
            s,
            "clflush size\t: {}\ncache_alignment\t: {}\naddress sizes\t: {} bits physical, {} bits virtual\npower management:\n\n",
            id.clflush, id.clflush, id.address_bits.0, id.address_bits.1
        );
    }
    s
}

// ---------------------------------------------------------------------------
// The /sys tree
// ---------------------------------------------------------------------------

/// A NIC attribute read live.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Live {
    Operstate,
    Speed,
}

/// A node of the tree.
enum SysNode {
    Dir(Vec<(String, Kind)>),
    File(String),
    /// An NVMe serial number (volume writers only).
    Serial(String),
    /// A NIC's link attribute, read when opened.
    Nic(u32, Live),
    /// A link: its target, relative to the link's directory.
    Link(String),
}

fn entries(names: &[&str], kind: Kind) -> Vec<(String, Kind)> {
    names.iter().map(|n| ((*n).to_string(), kind)).collect()
}

/// The GPU card's link target below `/sys` (`None`: no link).
fn card_link(hw: &Inventory) -> Option<String> {
    hw.gpu.as_ref()?.pci.map(|a| format!("bus/pci/devices/{}", pci_name(a)))
}

/// Follow the one link (`class/drm/card0/device`) when a path goes through
/// it, and the link itself too if `last` (an open, not an `lstat`).
fn follow(hw: &Inventory, rest: &str, last: bool) -> String {
    const LINK: &str = "class/drm/card0/device";
    if let Some(target) = card_link(hw) {
        if let Some(tail) = rest.strip_prefix(LINK).and_then(|t| t.strip_prefix('/')) {
            return format!("{target}/{tail}");
        }
        if last && rest == LINK {
            return target;
        }
    }
    rest.to_string()
}

fn hex16(v: u16) -> String {
    format!("0x{v:04x}\n")
}

/// Every USB device of `usb`, root hubs first (bus order), then the rest.
fn usb_all(usb: &UsbTree) -> Vec<UsbDevice> {
    let mut all: Vec<UsbDevice> = usb.buses.iter().map(UsbBus::as_device).collect();
    all.extend(usb.devices.iter().cloned());
    all
}

/// Attributes of a USB device directory (`manufacturer` / `product` only
/// when the device has them).
fn usb_device_dir(d: &UsbDevice) -> SysNode {
    let mut names = vec![
        "bConfigurationValue",
        "bDeviceClass",
        "bDeviceProtocol",
        "bDeviceSubClass",
        "bMaxPacketSize0",
        "bMaxPower",
        "bNumConfigurations",
        "bNumInterfaces",
        "bcdDevice",
        "bmAttributes",
        "busnum",
        "devnum",
        "devpath",
        "idProduct",
        "idVendor",
        "maxchild",
        "speed",
        "version",
    ];
    if d.manufacturer.is_some() {
        names.push("manufacturer");
    }
    if d.product_name.is_some() {
        names.push("product");
    }
    let mut e = entries(&names, Kind::File);
    e.extend(d.listed().iter().map(|i| (d.interface_name(i), Kind::Dir)));
    SysNode::Dir(e)
}

/// A USB device attribute, formatted as Linux's `drivers/usb/core/sysfs.c`.
fn usb_device_attr(d: &UsbDevice, attr: &str) -> Option<String> {
    Some(match attr {
        "idVendor" => format!("{:04x}\n", d.vendor),
        "idProduct" => format!("{:04x}\n", d.product),
        "bcdDevice" => format!("{:04x}\n", d.release),
        "bDeviceClass" => format!("{:02x}\n", d.class),
        "bDeviceSubClass" => format!("{:02x}\n", d.subclass),
        "bDeviceProtocol" => format!("{:02x}\n", d.protocol),
        "bMaxPacketSize0" => format!("{}\n", d.max_packet0),
        "bNumConfigurations" => format!("{}\n", d.configurations),
        // Empty without an active configuration, as on Linux.
        "bConfigurationValue" if d.config == 0 => "\n".into(),
        "bConfigurationValue" => format!("{}\n", d.config),
        "bNumInterfaces" if d.config == 0 => "\n".into(),
        "bNumInterfaces" => format!("{:2}\n", d.listed().len()),
        "bmAttributes" if d.config == 0 => "\n".into(),
        "bmAttributes" => format!("{:2x}\n", d.attributes),
        "bMaxPower" if d.config == 0 => "\n".into(),
        "bMaxPower" => format!("{}mA\n", d.max_power_ma),
        "speed" => format!("{}\n", d.speed.linux()),
        "busnum" => format!("{}\n", d.busnum),
        "devnum" => format!("{}\n", d.devnum),
        "devpath" => format!("{}\n", d.devpath()),
        "version" => format!("{:2x}.{:02x}\n", d.usb >> 8, d.usb & 0xff),
        "maxchild" => format!("{}\n", d.maxchild),
        "manufacturer" => format!("{}\n", d.manufacturer.as_ref()?),
        "product" => format!("{}\n", d.product_name.as_ref()?),
        _ => return None,
    })
}

/// A USB interface directory or attribute (`more` below it).
fn usb_interface(i: &UsbInterface, more: &[&str]) -> Option<SysNode> {
    let text = |s: String| Some(SysNode::File(s));
    match more {
        [] => Some(SysNode::Dir(entries(
            &[
                "bAlternateSetting",
                "bInterfaceClass",
                "bInterfaceNumber",
                "bInterfaceProtocol",
                "bInterfaceSubClass",
                "bNumEndpoints",
            ],
            Kind::File,
        ))),
        ["bInterfaceNumber"] => text(format!("{:02x}\n", i.number)),
        ["bAlternateSetting"] => text(format!("{:2}\n", 0)),
        ["bNumEndpoints"] => text(format!("{:02x}\n", i.endpoints)),
        ["bInterfaceClass"] => text(format!("{:02x}\n", i.class)),
        ["bInterfaceSubClass"] => text(format!("{:02x}\n", i.subclass)),
        ["bInterfaceProtocol"] => text(format!("{:02x}\n", i.protocol)),
        _ => None,
    }
}

/// `bus/usb/devices/<name>/<more>`.
fn usb_node(usb: &UsbTree, name: &str, more: &[&str]) -> Option<SysNode> {
    let all = usb_all(usb);
    if let Some(d) = all.iter().find(|d| d.name() == name) {
        return match more {
            [] => Some(usb_device_dir(d)),
            [attr] => match d.listed().iter().find(|i| d.interface_name(i) == *attr) {
                Some(i) => usb_interface(i, &[]),
                None => usb_device_attr(d, attr).map(SysNode::File),
            },
            [iface, rest @ ..] => {
                let i = d.listed().iter().find(|i| d.interface_name(i) == *iface)?;
                usb_interface(i, rest)
            }
        };
    }
    all.iter().find_map(|d| {
        let i = d.listed().iter().find(|i| d.interface_name(i) == name)?;
        usb_interface(i, more)
    })
}

fn node(hw: &Inventory, usb: &UsbTree, online: usize, rest: &str) -> Option<SysNode> {
    use SysNode::*;
    let parts: Vec<&str> = if rest.is_empty() { Vec::new() } else { rest.split('/').collect() };
    let dir = |names: &[&str]| Some(Dir(entries(names, Kind::Dir)));
    let files = |names: &[&str]| Some(Dir(entries(names, Kind::File)));
    let text = |s: String| Some(File(s));
    match parts.as_slice() {
        [] => dir(&["block", "bus", "class", "devices", "kernel"]),
        ["kernel"] => files(&["osrelease", "personality"]),
        ["kernel", "osrelease"] => text(format!("{RELEASE}\n")),
        ["kernel", "personality"] => text("linux-x86_64\n".into()),
        ["devices"] => dir(&["system"]),
        ["devices", "system"] => dir(&["cpu"]),
        ["devices", "system", "cpu"] => {
            let mut e = entries(&["kernel_max", "online", "possible", "present"], Kind::File);
            e.extend((0..online).map(|i| (format!("cpu{i}"), Kind::Dir)));
            Some(Dir(e))
        }
        ["devices", "system", "cpu", "online" | "possible" | "present"] => {
            text(if online <= 1 { "0\n".into() } else { format!("0-{}\n", online - 1) })
        }
        ["devices", "system", "cpu", "kernel_max"] => text("255\n".into()),
        ["devices", "system", "cpu", cpu, tail @ ..] => {
            let i: usize = cpu.strip_prefix("cpu")?.parse().ok()?;
            if i >= online || format!("cpu{i}") != *cpu {
                return None;
            }
            let n = hw.cpus.get(i);
            match (tail, n) {
                ([], None) => Some(Dir(Vec::new())),
                ([], Some(_)) => dir(&["cache", "topology"]),
                (["topology"], Some(_)) => files(&[
                    "core_cpus_list",
                    "core_id",
                    "core_siblings_list",
                    "package_cpus_list",
                    "physical_package_id",
                    "thread_siblings_list",
                ]),
                (["topology", f], Some(n)) => match *f {
                    "core_id" => text(format!("{}\n", n.core)),
                    "physical_package_id" => text(format!("{}\n", n.package)),
                    "thread_siblings_list" | "core_cpus_list" => text(format!("{}\n", cpu_list(&n.thread_siblings))),
                    "core_siblings_list" | "package_cpus_list" => text(format!("{}\n", cpu_list(&n.package_cpus))),
                    _ => None,
                },
                (["cache"], Some(n)) => {
                    Some(Dir((0..n.caches.len()).map(|m| (format!("index{m}"), Kind::Dir)).collect()))
                }
                (["cache", idx, more @ ..], Some(n)) => {
                    let m: usize = idx.strip_prefix("index")?.parse().ok()?;
                    let c = n.caches.get(m)?;
                    if format!("index{m}") != *idx {
                        return None;
                    }
                    match more {
                        [] => files(&[
                            "coherency_line_size",
                            "level",
                            "shared_cpu_list",
                            "size",
                            "type",
                            "ways_of_associativity",
                        ]),
                        ["level"] => text(format!("{}\n", c.level)),
                        ["type"] => text(
                            match c.kind {
                                CacheType::Data => "Data\n",
                                CacheType::Instruction => "Instruction\n",
                                CacheType::Unified => "Unified\n",
                            }
                            .into(),
                        ),
                        ["size"] => text(format!("{}K\n", c.size / 1024)),
                        ["shared_cpu_list"] => text(format!("{}\n", cpu_list(&c.shared))),
                        ["coherency_line_size"] => text(format!("{}\n", c.line)),
                        ["ways_of_associativity"] => text(format!("{}\n", c.ways)),
                        _ => None,
                    }
                }
                _ => None,
            }
        }
        ["bus"] => dir(&["pci", "usb"]),
        ["bus", "usb"] => dir(&["devices"]),
        ["bus", "usb", "devices"] => {
            let mut e = Vec::new();
            for d in usb_all(usb) {
                e.push((d.name(), Kind::Dir));
                e.extend(d.listed().iter().map(|i| (d.interface_name(i), Kind::Dir)));
            }
            Some(Dir(e))
        }
        ["bus", "usb", "devices", name, more @ ..] => usb_node(usb, name, more),
        ["bus", "pci"] => dir(&["devices"]),
        ["bus", "pci", "devices"] => Some(Dir(hw.pci.iter().map(|f| (f.name(), Kind::Dir)).collect())),
        ["bus", "pci", "devices", name, more @ ..] => {
            let f = hw.pci.iter().find(|f| f.name() == *name)?;
            match more {
                [] => files(&["class", "device", "revision", "subsystem_device", "subsystem_vendor", "vendor"]),
                ["vendor"] => text(hex16(f.vendor)),
                ["device"] => text(hex16(f.device)),
                ["class"] => text(format!("0x{:06x}\n", f.class & 0xff_ffff)),
                ["revision"] => text(format!("0x{:02x}\n", f.revision)),
                ["subsystem_vendor"] => text(hex16(f.subsystem_vendor)),
                ["subsystem_device"] => text(hex16(f.subsystem_device)),
                _ => None,
            }
        }
        ["class"] => dir(&["drm", "input", "net", "nvme"]),
        ["class", "drm"] => {
            let mut e = Vec::new();
            if let Some(g) = &hw.gpu {
                e.push(("card0".to_string(), Kind::Dir));
                e.extend(g.connectors.iter().map(|c| (format!("card0-{}", c.0), Kind::Dir)));
            }
            Some(Dir(e))
        }
        ["class", "drm", "card0", more @ ..] => {
            hw.gpu.as_ref()?;
            match more {
                [] => {
                    let mut e = vec![("dev".to_string(), Kind::File)];
                    if card_link(hw).is_some() {
                        e.push(("device".into(), Kind::Link));
                    }
                    Some(Dir(e))
                }
                ["dev"] => text("226:0\n".into()),
                // Relative to `class/drm/card0`.
                ["device"] => card_link(hw).map(|t| Link(format!("../../../{t}"))),
                _ => None,
            }
        }
        ["class", "drm", conn, more @ ..] => {
            let name = conn.strip_prefix("card0-")?;
            let (_, connected, modes) = hw.gpu.as_ref()?.connectors.iter().find(|c| c.0 == name)?;
            match more {
                [] => files(&["modes", "status"]),
                ["modes"] => text(modes.iter().map(|m| format!("{m}\n")).collect()),
                ["status"] => text(if *connected { "connected\n" } else { "disconnected\n" }.into()),
                _ => None,
            }
        }
        ["class", "input"] => dir(&["event0", "event1"]),
        ["class", "input", ev @ ("event0" | "event1"), more @ ..] => {
            let dev = u8::from(*ev == "event1");
            match more {
                [] => Some(Dir(vec![("dev".into(), Kind::File), ("device".into(), Kind::Dir)])),
                ["dev"] => text(format!("13:{}\n", 64 + u32::from(dev))),
                ["device"] => files(&["name"]),
                ["device", "name"] => {
                    let n = crate::input::device_name(dev);
                    text(format!("{n}\n"))
                }
                _ => None,
            }
        }
        ["class", "net"] => Some(Dir((0..hw.nics.len()).map(|i| (format!("eth{i}"), Kind::Dir)).collect())),
        ["class", "net", eth, more @ ..] => {
            let i: usize = eth.strip_prefix("eth")?.parse().ok()?;
            let nic = hw.nics.get(i)?;
            if format!("eth{i}") != *eth {
                return None;
            }
            match more {
                [] => files(&["address", "mtu", "operstate", "speed"]),
                ["address"] => {
                    let m = nic.mac;
                    text(format!("{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}\n", m[0], m[1], m[2], m[3], m[4], m[5]))
                }
                ["mtu"] => text(format!("{}\n", nic.mtu)),
                ["operstate"] => Some(Nic(i as u32, Live::Operstate)),
                ["speed"] => Some(Nic(i as u32, Live::Speed)),
                _ => None,
            }
        }
        ["class", "nvme"] => Some(Dir((0..hw.nvme.len()).map(|i| (format!("nvme{i}"), Kind::Dir)).collect())),
        ["class", "nvme", name, more @ ..] => {
            let i: usize = name.strip_prefix("nvme")?.parse().ok()?;
            let c = hw.nvme.get(i)?;
            if format!("nvme{i}") != *name {
                return None;
            }
            match more {
                [] => files(&["firmware_rev", "model", "serial"]),
                ["model"] => text(format!("{}\n", c.model)),
                ["firmware_rev"] => text(format!("{}\n", c.firmware)),
                ["serial"] => Some(Serial(format!("{}\n", c.serial))),
                _ => None,
            }
        }
        ["block"] => Some(Dir(block_devices(hw).into_iter().map(|(n, _)| (n, Kind::Dir)).collect())),
        ["block", name, more @ ..] => {
            let (_, sectors) = block_devices(hw).into_iter().find(|(n, _)| n == name)?;
            match more {
                [] => files(&["size"]),
                ["size"] => text(format!("{sectors}\n")),
                _ => None,
            }
        }
        _ => None,
    }
}

/// `nvmeNnM` block devices with their 512-byte sector counts.
fn block_devices(hw: &Inventory) -> Vec<(String, u64)> {
    let mut out = Vec::new();
    for (i, c) in hw.nvme.iter().enumerate() {
        for &(nsid, sectors) in &c.namespaces {
            out.push((format!("nvme{i}n{nsid}"), sectors));
        }
    }
    out
}

/// The kernel's USB snapshot, taken only for paths under `bus/usb`.
fn usb_of<H: Host>(host: &H, rest: &str) -> UsbTree {
    if rest == "bus/usb" || rest.starts_with("bus/usb/") { host.usb() } else { UsbTree::default() }
}

/// Metadata of a `/sys` node.
pub(crate) struct SysStat {
    pub ino: u64,
    pub kind: Kind,
    pub size: u64,
}

/// Size every regular `/sys` file reports (a sysfs attribute's page).
pub(crate) const ATTR_SIZE: u64 = 4096;

impl<S: UserSpace> Linux<S> {
    /// The kernel's hardware inventory (replaces the previous one; the NIC
    /// list is kept unless the new one names NICs).
    pub fn set_inventory(&mut self, mut hw: Inventory) {
        if hw.nics.is_empty() {
            hw.nics = core::mem::take(&mut self.hw.nics);
        }
        self.hw = hw;
    }

    /// The NICs, once the mesh is attached (`eth0`, ... in mesh order).
    pub fn set_nics(&mut self, nics: Vec<Nic>) {
        self.hw.nics = nics;
    }

    /// Open `/sys/<rest>` for `pid`.
    pub(crate) fn sys_open<H: Host<Space = S>>(&mut self, host: &mut H, pid: Id, rest: &str) -> Result<Opened, Errno> {
        let online = host.system().cpus.max(1);
        let rest = follow(&self.hw, rest, true);
        let path = format!("/sys/{rest}");
        let usb = usb_of(host, &rest);
        Ok(match node(&self.hw, &usb, online, &rest).ok_or(ENOENT)? {
            SysNode::Dir(names) => Opened::Dir(
                names.into_iter().map(|(n, kind)| Dirent { ino: ino(&format!("{path}/{n}")), kind, name: n }).collect(),
            ),
            SysNode::File(s) => Opened::File(s.into_bytes()),
            SysNode::Serial(s) => {
                self.authorize(host, pid, cherub_cap::Rights::WRITE, None)?;
                Opened::File(s.into_bytes())
            }
            SysNode::Nic(nic, what) => {
                let (agent, net) = (self.cfg.agent, self.cfg.net.ok_or(ENODEV)?);
                let HostVal::Nic(f) = self.host_job(HostJob::NetNicInfo { agent, net, nic })? else {
                    return Err(EIO);
                };
                Opened::File(
                    match what {
                        Live::Operstate => (if f.link_up { "up\n" } else { "down\n" }).to_string(),
                        Live::Speed if f.link_up && f.speed_mbps > 0 => format!("{}\n", f.speed_mbps),
                        Live::Speed => "-1\n".to_string(),
                    }
                    .into_bytes(),
                )
            }
            // Followed above.
            SysNode::Link(_) => return Err(ENOENT),
        })
    }

    /// Metadata of `/sys/<rest>` (a link is reported as a link).
    pub(crate) fn sys_lookup<H: Host<Space = S>>(&self, host: &mut H, rest: &str) -> Result<SysStat, Errno> {
        let online = host.system().cpus.max(1);
        let rest = follow(&self.hw, rest, false);
        let ino = ino(&format!("/sys/{rest}"));
        let usb = usb_of(host, &rest);
        Ok(match node(&self.hw, &usb, online, &rest).ok_or(ENOENT)? {
            SysNode::Dir(_) => SysStat { ino, kind: Kind::Dir, size: 0 },
            SysNode::Link(t) => SysStat { ino, kind: Kind::Link, size: t.len() as u64 },
            SysNode::File(_) | SysNode::Serial(_) | SysNode::Nic(..) => {
                SysStat { ino, kind: Kind::File, size: ATTR_SIZE }
            }
        })
    }

    /// `readlink` under `/sys`.
    pub(crate) fn sys_readlink<H: Host<Space = S>>(&self, host: &mut H, rest: &str) -> Result<String, Errno> {
        let online = host.system().cpus.max(1);
        let rest = follow(&self.hw, rest, false);
        let usb = usb_of(host, &rest);
        match node(&self.hw, &usb, online, &rest).ok_or(ENOENT)? {
            SysNode::Link(t) => Ok(t),
            _ => Err(EINVAL),
        }
    }
}
