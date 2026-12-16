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
//!   process that may write the volume reads it (others: `EACCES`).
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
//! kernel/{osrelease,personality}
//! ```
//!
//! Directories are plain directories except `class/drm/card0/device`, the
//! one link (followed when a path goes through it). Regular files report
//! a size of 4096, as sysfs attributes do.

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

fn node(hw: &Inventory, online: usize, rest: &str) -> Option<SysNode> {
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
        ["bus"] => dir(&["pci"]),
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
        Ok(match node(&self.hw, online, &rest).ok_or(ENOENT)? {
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
        Ok(match node(&self.hw, online, &rest).ok_or(ENOENT)? {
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
        match node(&self.hw, online, &rest).ok_or(ENOENT)? {
            SysNode::Link(t) => Ok(t),
            _ => Err(EINVAL),
        }
    }
}
