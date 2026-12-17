//! `/sys` hardware inventory and `/proc/cpuinfo` ([`crate::sysfs`]).

use super::*;
use crate::sysfs::{
    CacheNode, CacheType, CpuNode, GpuCard, Inventory, Nic, NvmeController, PciFunction, cpu_list, identify,
};

const O_DIRECTORY: u64 = 0o200000;
const AMD_BRAND: &str = "AMD Ryzen 7 9800X3D 8-Core Processor";

fn regs(s: &[u8]) -> [u32; 4] {
    let mut b = [0u8; 16];
    b[..s.len()].copy_from_slice(s);
    core::array::from_fn(|i| u32::from_le_bytes(b[i * 4..i * 4 + 4].try_into().unwrap()))
}

/// A Zen 5 desktop part as CPUID reports it (with the AVX family, XSAVE
/// and FSGSBASE present, which Aetherion does not enable for Ring 3).
fn amd_cpuid(leaf: u32, sub: u32) -> [u32; 4] {
    let brand = format!("{AMD_BRAND:<47}\0");
    let b = brand.as_bytes();
    match (leaf, sub) {
        (0, _) => {
            let v = b"AuthenticAMD";
            let w = |i: usize| u32::from_le_bytes(v[i..i + 4].try_into().unwrap());
            [0x10, w(0), w(8), w(4)]
        }
        (1, _) => {
            // Family 0xf + 0xa = 25, model 0x61 = 97, stepping 2.
            let eax = (0xa << 20) | (6 << 16) | (0xf << 8) | (1 << 4) | 2;
            let ecx = [0, 9, 12, 13, 19, 20, 22, 23, 25, 26, 27, 28, 29, 30, 31].iter().fold(0u32, |a, b| a | 1 << b);
            let edx = [0, 4, 8, 15, 19, 23, 24, 25, 26, 28].iter().fold(0u32, |a, b| a | 1 << b);
            [eax, 8 << 8, ecx, edx]
        }
        (7, 0) => {
            let ebx = [0, 3, 5, 7, 8, 16, 20, 29].iter().fold(0u32, |a, b| a | 1 << b);
            [1, ebx, 1 << 9, 0]
        }
        (7, 1) => [1 << 4, 0, 0, 0],
        (0x8000_0000, _) => [0x8000_0008, 0, 0, 0],
        (0x8000_0001, _) => [0, 0, 1 | 1 << 2 | 1 << 5 | 1 << 6, 1 << 11 | 1 << 20 | 1 << 29],
        (0x8000_0002, _) => regs(&b[0..16]),
        (0x8000_0003, _) => regs(&b[16..32]),
        (0x8000_0004, _) => regs(&b[32..48]),
        (0x8000_0007, _) => [0, 0, 0, 1 << 8],
        (0x8000_0008, _) => [0x3030, 0, 0, 0],
        _ => [0; 4],
    }
}

/// An Intel part: family 6 with an extended model, a right-justified brand.
fn intel_cpuid(leaf: u32, _sub: u32) -> [u32; 4] {
    let brand = "      Intel(R) Core(TM) i7-8700K CPU @ 3.70GHz\0\0";
    let b = brand.as_bytes();
    match leaf {
        0 => {
            let v = b"GenuineIntel";
            let w = |i: usize| u32::from_le_bytes(v[i..i + 4].try_into().unwrap());
            [0x16, w(0), w(8), w(4)]
        }
        1 => [0x0009_06ea, 8 << 8, 1 << 23, 1 << 25 | 1 << 26],
        0x8000_0000 => [0x8000_0004, 0, 0, 0],
        0x8000_0002 => regs(&b[0..16]),
        0x8000_0003 => regs(&b[16..32]),
        0x8000_0004 => regs(&b[32..48]),
        _ => [0; 4],
    }
}

/// One package, two cores of two threads, L1d/L1i/L2 per core, one L3.
fn cpus() -> Vec<CpuNode> {
    (0..4u32)
        .map(|i| {
            let core = i / 2;
            let pair = vec![core * 2, core * 2 + 1];
            let cache = |level, kind, size, ways, shared: &Vec<u32>| CacheNode {
                level,
                kind,
                size,
                line: 64,
                ways,
                shared: shared.clone(),
            };
            CpuNode {
                apic_id: i,
                package: 0,
                core,
                thread_siblings: pair.clone(),
                package_cpus: vec![0, 1, 2, 3],
                caches: vec![
                    cache(1, CacheType::Data, 48 << 10, 12, &pair),
                    cache(1, CacheType::Instruction, 32 << 10, 8, &pair),
                    cache(2, CacheType::Unified, 1 << 20, 16, &pair),
                    cache(3, CacheType::Unified, 96 << 20, 16, &vec![0, 1, 2, 3]),
                ],
            }
        })
        .collect()
}

fn inventory(gpu_pci: bool) -> Inventory {
    Inventory {
        cpu: Some(identify(amd_cpuid)),
        tsc_khz: 4_700_123,
        cpus: cpus(),
        pci: vec![
            PciFunction {
                addr: (0, 0, 1, 0),
                vendor: 0x1af4,
                device: 0x1050,
                class: 0x03_0000,
                revision: 1,
                subsystem_vendor: 0x1af4,
                subsystem_device: 0x1100,
            },
            PciFunction {
                addr: (0, 0, 4, 0),
                vendor: 0x1b36,
                device: 0x000d,
                class: 0x0c_0330,
                revision: 1,
                subsystem_vendor: 0x1af4,
                subsystem_device: 0x1100,
            },
        ],
        nvme: vec![NvmeController {
            model: "QEMU NVMe Ctrl".into(),
            serial: "aetherion0".into(),
            firmware: "10.2.0".into(),
            namespaces: vec![(1, 131_072), (2, 32_768)],
        }],
        gpu: Some(GpuCard {
            pci: gpu_pci.then_some((0, 0, 1, 0)),
            connectors: vec![("Virtual-1".into(), true, vec!["1280x800".into(), "1024x768".into()])],
        }),
        nics: vec![Nic { mac: [0x52, 0x54, 0, 0x12, 0x34, 0x56], mtu: 1500 }],
    }
}

impl World {
    fn text(&mut self, pid: Id, path: &str) -> String {
        String::from_utf8(self.slurp(pid, path)).unwrap()
    }

    pub(crate) fn ls(&mut self, pid: Id, path: &str) -> Vec<String> {
        let d = self.open(pid, path, O_DIRECTORY);
        assert!(d >= 0, "open {path}: {d}");
        let buf = self.scratch(pid, 8192);
        let n = self.call(pid, nr::GETDENTS64, &[d as u64, buf, 8192]);
        assert!(n >= 0);
        let raw = self.peek(pid, buf, n as usize);
        assert_eq!(self.call(pid, nr::CLOSE, &[d as u64]), 0);
        dirents(&raw).into_iter().map(|(n, _)| n).filter(|n| n != "." && n != "..").collect()
    }

    /// `(st_mode, st_size)` of `path` (`Err(-errno)`).
    fn stat_of(&mut self, pid: Id, path: &str) -> Result<(u32, u64), i64> {
        let p = self.cstr(pid, path);
        let buf = self.scratch(pid, 4096);
        match self.call(pid, nr::STAT, &[p, buf]) {
            0 => {
                let b = self.peek(pid, buf, 144);
                Ok((g32(&b, 24), u64::from_le_bytes(b[48..56].try_into().unwrap())))
            }
            e => Err(e),
        }
    }
}

#[test]
fn cpuid_is_decoded_as_linux_reports_it_and_unusable_flags_are_masked() {
    let id = identify(amd_cpuid);
    assert_eq!(id.vendor, "AuthenticAMD");
    assert_eq!((id.family, id.model, id.stepping), (25, 97, 2));
    assert_eq!(id.brand, AMD_BRAND);
    assert_eq!(id.level, 0x10);
    assert_eq!(id.clflush, 64);
    assert_eq!(id.address_bits, (48, 48));
    for f in [
        "fpu",
        "tsc",
        "cmov",
        "mmx",
        "fxsr",
        "sse",
        "sse2",
        "ht",
        "pni",
        "ssse3",
        "cx16",
        "sse4_1",
        "sse4_2",
        "movbe",
        "popcnt",
        "aes",
        "rdrand",
        "hypervisor",
        "bmi1",
        "bmi2",
        "smep",
        "smap",
        "sha_ni",
        "lahf_lm",
        "svm",
        "abm",
        "sse4a",
        "syscall",
        "nx",
        "lm",
        "constant_tsc",
        "nonstop_tsc",
    ] {
        assert!(id.flags.contains(&f), "{f} reported: {:?}", id.flags);
    }
    // Ring 3 runs with FXSAVE state only and CR4.FSGSBASE clear.
    for f in ["xsave", "osxsave", "avx", "avx2", "fma", "f16c", "fsgsbase", "avx512f", "vaes", "avx_vnni"] {
        assert!(!id.flags.contains(&f), "{f} must be masked: {:?}", id.flags);
    }

    let intel = identify(intel_cpuid);
    assert_eq!(intel.vendor, "GenuineIntel");
    assert_eq!((intel.family, intel.model, intel.stepping), (6, 158, 10), "extended model folded in for family 6");
    assert_eq!(intel.brand, "Intel(R) Core(TM) i7-8700K CPU @ 3.70GHz", "leading spaces trimmed");
    assert_eq!(intel.flags, ["sse", "sse2", "popcnt"]);
    assert_eq!(intel.address_bits, (0, 0), "no leaf 0x80000008");

    assert_eq!(cpu_list(&[0, 1, 2, 3]), "0-3");
    assert_eq!(cpu_list(&[5, 0, 2, 3, 9, 8]), "0,2-3,5,8-9");
    assert_eq!(cpu_list(&[]), "");
}

#[test]
fn proc_cpuinfo_names_the_cpu_its_topology_and_caches() {
    let mut w = world();
    let pid = w.start("/bin/prog", &["prog"], rw());
    // Without an inventory: the generic text.
    assert!(w.text(pid, "/proc/cpuinfo").contains("model name\t: x86-64-v3"));
    w.l.set_inventory(inventory(true));
    let info = w.text(pid, "/proc/cpuinfo");
    let blocks: Vec<&str> = info.split("\n\n").filter(|b| !b.is_empty()).collect();
    assert_eq!(blocks.len(), 4, "{info}");
    for (i, b) in blocks.iter().enumerate() {
        assert!(b.starts_with(&format!("processor\t: {i}\n")), "{b}");
        for line in [
            "vendor_id\t: AuthenticAMD",
            "cpu family\t: 25",
            "model\t\t: 97",
            &format!("model name\t: {AMD_BRAND}"),
            "stepping\t: 2",
            "cpu MHz\t\t: 4700.123",
            "cache size\t: 1024 KB",
            "physical id\t: 0",
            "siblings\t: 4",
            &format!("core id\t\t: {}", i / 2),
            "cpu cores\t: 2",
            &format!("apicid\t\t: {i}"),
            "cpuid level\t: 16",
            "clflush size\t: 64",
            "address sizes\t: 48 bits physical, 48 bits virtual",
        ] {
            assert!(b.lines().any(|l| l == line), "{line:?} in\n{b}");
        }
        let flags = b.lines().find_map(|l| l.strip_prefix("flags\t\t: ")).unwrap();
        let flags: Vec<&str> = flags.split(' ').collect();
        assert!(flags.contains(&"sse4_2") && flags.contains(&"bmi2") && !flags.contains(&"avx2"), "{flags:?}");
    }
    w.exit(pid, 0);
    w.l.reap(pid);
    w.assert_no_leaks();
}

#[test]
fn sys_cpu_topology_and_cache_nodes() {
    let mut w = world();
    let pid = w.start("/bin/prog", &["prog"], rw());
    w.l.set_inventory(inventory(true));
    let cpu = w.ls(pid, "/sys/devices/system/cpu");
    for n in ["online", "possible", "present", "kernel_max", "cpu0", "cpu1", "cpu2", "cpu3"] {
        assert!(cpu.iter().any(|x| x == n), "{n} in {cpu:?}");
    }
    assert_eq!(w.ls(pid, "/sys/devices/system/cpu/cpu2"), ["cache", "topology"]);
    let t = "/sys/devices/system/cpu/cpu3/topology";
    assert_eq!(w.text(pid, &format!("{t}/core_id")), "1\n");
    assert_eq!(w.text(pid, &format!("{t}/physical_package_id")), "0\n");
    assert_eq!(w.text(pid, &format!("{t}/thread_siblings_list")), "2-3\n");
    assert_eq!(w.text(pid, &format!("{t}/core_cpus_list")), "2-3\n");
    assert_eq!(w.text(pid, &format!("{t}/package_cpus_list")), "0-3\n");
    let c = "/sys/devices/system/cpu/cpu1/cache";
    assert_eq!(w.ls(pid, c), ["index0", "index1", "index2", "index3"]);
    let idx = |m: u32, f: &str| format!("{c}/index{m}/{f}");
    assert_eq!(w.text(pid, &idx(0, "type")), "Data\n");
    assert_eq!(w.text(pid, &idx(0, "size")), "48K\n");
    assert_eq!(w.text(pid, &idx(1, "type")), "Instruction\n");
    assert_eq!(w.text(pid, &idx(1, "level")), "1\n");
    assert_eq!(w.text(pid, &idx(2, "shared_cpu_list")), "0-1\n");
    assert_eq!(w.text(pid, &idx(3, "level")), "3\n");
    assert_eq!(w.text(pid, &idx(3, "type")), "Unified\n");
    assert_eq!(w.text(pid, &idx(3, "size")), "98304K\n", "a V-Cache L3 shows as its size");
    assert_eq!(w.text(pid, &idx(3, "shared_cpu_list")), "0-3\n");
    assert_eq!(w.text(pid, &idx(3, "coherency_line_size")), "64\n");
    assert_eq!(w.text(pid, &idx(3, "ways_of_associativity")), "16\n");
    for absent in [
        "/sys/devices/system/cpu/cpu4",
        "/sys/devices/system/cpu/cpu01",
        "/sys/devices/system/cpu/cpu1/cache/index4",
        "/sys/devices/system/cpu/cpu1/cache/index01/size",
        "/sys/devices/system/cpu/cpu1/topology/nope",
    ] {
        assert_eq!(w.open(pid, absent, 0), -ENOENT, "{absent}");
    }
    w.exit(pid, 0);
    w.l.reap(pid);
    w.assert_no_leaks();
}

#[test]
fn sys_devices_pci_nvme_block_drm_net_input() {
    let mut w = world();
    let pid = w.start("/bin/prog", &["prog"], rw());
    let reader = w.start("/bin/prog", &["prog"], Rights::READ);
    // Before the kernel's inventory: classes exist, empty; nothing else.
    assert_eq!(w.ls(pid, "/sys"), ["block", "bus", "class", "devices", "kernel"]);
    assert_eq!(w.ls(pid, "/sys/class"), ["drm", "input", "net", "nvme"]);
    for d in ["/sys/class/drm", "/sys/class/net", "/sys/class/nvme", "/sys/block", "/sys/bus/pci/devices"] {
        assert!(w.ls(pid, d).is_empty(), "{d}");
    }
    assert_eq!(w.open(pid, "/sys/class/nvme/nvme0/model", 0), -ENOENT);
    assert_eq!(w.open(pid, "/sys/class/net/eth0/address", 0), -ENOENT);

    w.l.set_inventory(inventory(true));
    // PCI.
    assert_eq!(w.ls(pid, "/sys/bus/pci/devices"), ["0000:00:01.0", "0000:00:04.0"]);
    let x = "/sys/bus/pci/devices/0000:00:04.0";
    assert_eq!(w.ls(pid, x), ["class", "device", "revision", "subsystem_device", "subsystem_vendor", "vendor"]);
    assert_eq!(w.text(pid, &format!("{x}/vendor")), "0x1b36\n");
    assert_eq!(w.text(pid, &format!("{x}/device")), "0x000d\n");
    assert_eq!(w.text(pid, &format!("{x}/class")), "0x0c0330\n");
    assert_eq!(w.text(pid, &format!("{x}/revision")), "0x01\n");
    assert_eq!(w.text(pid, &format!("{x}/subsystem_vendor")), "0x1af4\n");
    assert_eq!(w.text(pid, &format!("{x}/subsystem_device")), "0x1100\n");
    assert_eq!(w.open(pid, "/sys/bus/pci/devices/0000:00:05.0/vendor", 0), -ENOENT);

    // NVMe: the serial only for processes that may write the volume.
    assert_eq!(w.ls(pid, "/sys/class/nvme"), ["nvme0"]);
    assert_eq!(w.ls(pid, "/sys/class/nvme/nvme0"), ["firmware_rev", "model", "serial"]);
    assert_eq!(w.text(pid, "/sys/class/nvme/nvme0/model"), "QEMU NVMe Ctrl\n");
    assert_eq!(w.text(pid, "/sys/class/nvme/nvme0/firmware_rev"), "10.2.0\n");
    assert_eq!(w.text(pid, "/sys/class/nvme/nvme0/serial"), "aetherion0\n");
    assert_eq!(w.text(reader, "/sys/class/nvme/nvme0/model"), "QEMU NVMe Ctrl\n");
    assert_eq!(w.open(reader, "/sys/class/nvme/nvme0/serial", 0), -EACCES);
    assert_eq!(w.stat_of(reader, "/sys/class/nvme/nvme0/serial").unwrap().0, 0o100444, "listed and stat-able");
    assert_eq!(w.ls(pid, "/sys/block"), ["nvme0n1", "nvme0n2"]);
    assert_eq!(w.text(pid, "/sys/block/nvme0n1/size"), "131072\n");
    assert_eq!(w.text(pid, "/sys/block/nvme0n2/size"), "32768\n");
    assert_eq!(w.open(pid, "/sys/block/nvme0n3/size", 0), -ENOENT);

    // DRM: card0's device link leads to its PCI function.
    assert_eq!(w.ls(pid, "/sys/class/drm"), ["card0", "card0-Virtual-1"]);
    assert_eq!(w.ls(pid, "/sys/class/drm/card0"), ["dev", "device"]);
    assert_eq!(w.text(pid, "/sys/class/drm/card0/dev"), "226:0\n");
    let buf = w.scratch(pid, 4096);
    let p = w.cstr(pid, "/sys/class/drm/card0/device");
    let n = w.call(pid, nr::READLINK, &[p, buf, 200]);
    assert_eq!(String::from_utf8(w.peek(pid, buf, n as usize)).unwrap(), "../../../bus/pci/devices/0000:00:01.0");
    assert_eq!(w.stat_of(pid, "/sys/class/drm/card0/device").unwrap().0 & 0o170000, 0o120000, "a link");
    assert_eq!(w.text(pid, "/sys/class/drm/card0/device/vendor"), "0x1af4\n", "followed");
    assert_eq!(w.text(pid, "/sys/class/drm/card0/device/class"), "0x030000\n");
    assert!(w.ls(pid, "/sys/class/drm/card0/device").iter().any(|n| n == "vendor"));
    assert_eq!(w.text(pid, "/sys/class/drm/card0-Virtual-1/modes"), "1280x800\n1024x768\n");
    assert_eq!(w.text(pid, "/sys/class/drm/card0-Virtual-1/status"), "connected\n");
    let p = w.cstr(pid, "/sys/class/drm/card0/dev");
    assert_eq!(w.call(pid, nr::READLINK, &[p, buf, 200]), -EINVAL, "not a link");

    // Net: the address from the inventory, the link state read live.
    assert_eq!(w.ls(pid, "/sys/class/net"), ["eth0"]);
    assert_eq!(w.text(pid, "/sys/class/net/eth0/address"), "52:54:00:12:34:56\n");
    assert_eq!(w.text(pid, "/sys/class/net/eth0/mtu"), "1500\n");
    assert_eq!(w.text(pid, "/sys/class/net/eth0/operstate"), "up\n");
    assert_eq!(w.text(reader, "/sys/class/net/eth0/speed"), "-1\n", "an unknown speed");
    assert_eq!(w.open(pid, "/sys/class/net/eth1/address", 0), -ENOENT);

    // Input.
    assert_eq!(w.ls(pid, "/sys/class/input"), ["event0", "event1"]);
    assert_eq!(w.text(pid, "/sys/class/input/event0/device/name"), "Aetherion USB HID Keyboard\n");
    assert_eq!(w.text(pid, "/sys/class/input/event1/device/name"), "Aetherion USB HID Mouse\n");
    assert_eq!(w.text(pid, "/sys/class/input/event1/dev"), "13:65\n");
    assert_eq!(w.open(pid, "/sys/class/input/event2/device/name", 0), -ENOENT);

    for p in [pid, reader] {
        w.exit(p, 0);
        w.l.reap(p);
    }
    w.assert_no_leaks();
}

#[test]
fn sys_is_read_only_with_linux_modes_and_sizes() {
    let mut w = world();
    let pid = w.start("/bin/prog", &["prog"], rw());
    w.l.set_inventory(inventory(true));
    for f in [
        "/sys/bus/pci/devices/0000:00:01.0/vendor",
        "/sys/class/nvme/nvme0/serial",
        "/sys/class/net/eth0/address",
        "/sys/class/net/eth0/operstate",
        "/sys/block/nvme0n1/size",
        "/sys/devices/system/cpu/online",
    ] {
        assert_eq!(w.open(pid, f, O_WRONLY), -EACCES, "{f}");
        assert_eq!(w.open(pid, f, O_RDWR), -EACCES, "{f}");
        assert_eq!(w.stat_of(pid, f), Ok((0o100444, 4096)), "{f}");
        let fd = w.open(pid, f, 0);
        let buf = w.scratch(pid, 4096);
        assert_eq!(w.call(pid, nr::FSTAT, &[fd as u64, buf]), 0);
        let b = w.peek(pid, buf, 144);
        assert_eq!((g32(&b, 24), u64::from_le_bytes(b[48..56].try_into().unwrap())), (0o100444, 4096), "{f}");
        assert_eq!(w.write_str(pid, fd, b"1"), -EBADF, "{f}");
        assert_eq!(w.call(pid, nr::CLOSE, &[fd as u64]), 0);
    }
    assert_eq!(w.open(pid, "/sys/class/nvme/new", O_CREAT | O_WRONLY), -EACCES);
    for d in ["/sys", "/sys/class/net/eth0", "/sys/devices/system/cpu/cpu0/cache/index3"] {
        assert_eq!(w.stat_of(pid, d).map(|(m, _)| m), Ok(0o040555), "{d}");
    }
    let p = w.cstr(pid, "/sys/class/net/eth0/mtu");
    assert_eq!(w.call(pid, nr::CHMOD, &[p, 0o666]), -EPERM);
    w.exit(pid, 0);
    w.l.reap(pid);
    w.assert_no_leaks();
}

#[test]
fn the_gop_card_has_no_device_link_and_nics_follow_the_mesh() {
    let mut w = world();
    let pid = w.start("/bin/prog", &["prog"], rw());
    let mut hw = inventory(false);
    hw.nics.clear();
    w.l.set_inventory(hw);
    assert_eq!(w.ls(pid, "/sys/class/drm/card0"), ["dev"]);
    assert_eq!(w.open(pid, "/sys/class/drm/card0/device", 0), -ENOENT);
    assert_eq!(w.open(pid, "/sys/class/drm/card0/device/vendor", 0), -ENOENT);
    assert!(w.ls(pid, "/sys/class/net").is_empty());
    // The mesh attaches later; a later inventory keeps its NICs.
    w.l.set_nics(vec![Nic { mac: [2, 0, 0, 0, 0, 1], mtu: 1500 }, Nic { mac: [2, 0, 0, 0, 0, 2], mtu: 9000 }]);
    let mut again = inventory(false);
    again.nics.clear();
    w.l.set_inventory(again);
    assert_eq!(w.ls(pid, "/sys/class/net"), ["eth0", "eth1"]);
    assert_eq!(w.text(pid, "/sys/class/net/eth1/mtu"), "9000\n");
    // The test host knows one NIC: eth1's live state cannot be read.
    assert_eq!(w.open(pid, "/sys/class/net/eth1/operstate", 0), -ENODEV);
    w.exit(pid, 0);
    w.l.reap(pid);
    w.assert_no_leaks();
}

// ---- /sys/bus/usb ----------------------------------------------------------

use crate::sysfs::{UsbBus, UsbDevice, UsbInterface, UsbSpeed, UsbTree};

/// QEMU's `usb-kbd` / `usb-mouse` (vendor 0627, product 0001) at `path`.
fn qemu_hid(path: &[u8], devnum: u8, mouse: bool) -> UsbDevice {
    UsbDevice {
        busnum: 1,
        path: path.to_vec(),
        devnum,
        speed: UsbSpeed::Full,
        vendor: 0x0627,
        product: 0x0001,
        release: 0,
        usb: 0x0200,
        max_packet0: 8,
        configurations: 1,
        config: 1,
        attributes: 0xa0,
        max_power_ma: 100,
        manufacturer: Some("QEMU".into()),
        product_name: Some(if mouse { "QEMU USB Mouse" } else { "QEMU USB Keyboard" }.into()),
        interfaces: vec![UsbInterface {
            number: 0,
            endpoints: 1,
            class: 3,
            subclass: 1,
            protocol: 1 + u8::from(mouse),
        }],
        ..Default::default()
    }
}

/// One xHCI (4 USB2 + 4 USB3 root ports) with the hub self-test's tree:
/// a full-speed hub on root port 1, the keyboard and mouse on its ports.
fn usb_tree(keyboard: bool) -> UsbTree {
    let hub = UsbDevice {
        busnum: 1,
        path: vec![1],
        devnum: 2,
        speed: UsbSpeed::Full,
        vendor: 0x0409,
        product: 0x55aa,
        release: 0x0101,
        usb: 0x0110,
        class: 9,
        max_packet0: 8,
        configurations: 1,
        config: 1,
        attributes: 0xe0,
        max_power_ma: 0,
        maxchild: 8,
        manufacturer: Some("QEMU".into()),
        product_name: Some("QEMU USB Hub".into()),
        interfaces: vec![UsbInterface { number: 0, endpoints: 1, class: 9, subclass: 0, protocol: 0 }],
        ..Default::default()
    };
    let mut devices = vec![hub, qemu_hid(&[1, 2], 4, true)];
    if keyboard {
        devices.insert(1, qemu_hid(&[1, 1], 3, false));
    }
    UsbTree {
        buses: vec![
            UsbBus { busnum: 1, usb3: false, speed: UsbSpeed::High, ports: 4 },
            UsbBus { busnum: 2, usb3: true, speed: UsbSpeed::Super, ports: 4 },
        ],
        devices,
    }
}

#[test]
fn sys_bus_usb_lists_root_hubs_hubs_and_the_devices_behind_them() {
    let mut w = world();
    let pid = w.start("/bin/prog", &["prog"], Rights::READ);
    w.l.set_inventory(inventory(true));
    assert_eq!(w.ls(pid, "/sys/bus"), ["pci", "usb"]);
    assert_eq!(w.ls(pid, "/sys/bus/usb"), ["devices"]);
    // No controller: an empty bus.
    assert!(w.ls(pid, "/sys/bus/usb/devices").is_empty());
    assert_eq!(w.open(pid, "/sys/bus/usb/devices/usb1", O_DIRECTORY), -ENOENT);

    w.h.usb = usb_tree(true);
    assert_eq!(
        w.ls(pid, "/sys/bus/usb/devices"),
        ["usb1", "1-0:1.0", "usb2", "2-0:1.0", "1-1", "1-1:1.0", "1-1.1", "1-1.1:1.0", "1-1.2", "1-1.2:1.0"]
    );
    // The keyboard behind the hub, as Linux prints it.
    let k = "/sys/bus/usb/devices/1-1.1";
    assert_eq!(
        w.ls(pid, k),
        [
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
            "manufacturer",
            "product",
            "1-1.1:1.0",
        ]
    );
    for (attr, want) in [
        ("idVendor", "0627\n"),
        ("idProduct", "0001\n"),
        ("bcdDevice", "0000\n"),
        ("bDeviceClass", "00\n"),
        ("bDeviceSubClass", "00\n"),
        ("bDeviceProtocol", "00\n"),
        ("bMaxPacketSize0", "8\n"),
        ("bNumConfigurations", "1\n"),
        ("bConfigurationValue", "1\n"),
        ("bNumInterfaces", " 1\n"),
        ("bmAttributes", "a0\n"),
        ("bMaxPower", "100mA\n"),
        ("speed", "12\n"),
        ("busnum", "1\n"),
        ("devnum", "3\n"),
        ("devpath", "1.1\n"),
        ("version", " 2.00\n"),
        ("maxchild", "0\n"),
        ("manufacturer", "QEMU\n"),
        ("product", "QEMU USB Keyboard\n"),
    ] {
        assert_eq!(w.text(pid, &format!("{k}/{attr}")), want, "{attr}");
    }
    // A HID boot mouse's interface reads 03/01/02, at the top level and
    // inside its device's directory.
    for m in ["/sys/bus/usb/devices/1-1.2:1.0", "/sys/bus/usb/devices/1-1.2/1-1.2:1.0"] {
        assert_eq!(
            w.ls(pid, m),
            [
                "bAlternateSetting",
                "bInterfaceClass",
                "bInterfaceNumber",
                "bInterfaceProtocol",
                "bInterfaceSubClass",
                "bNumEndpoints"
            ]
        );
        let class: Vec<String> = ["bInterfaceClass", "bInterfaceSubClass", "bInterfaceProtocol"]
            .iter()
            .map(|a| w.text(pid, &format!("{m}/{a}")).trim().to_string())
            .collect();
        assert_eq!(class.join("/"), "03/01/02");
        assert_eq!(w.text(pid, &format!("{m}/bInterfaceNumber")), "00\n");
        assert_eq!(w.text(pid, &format!("{m}/bAlternateSetting")), " 0\n");
        assert_eq!(w.text(pid, &format!("{m}/bNumEndpoints")), "01\n");
    }
    // The hub: class 09, its ports.
    assert_eq!(w.text(pid, "/sys/bus/usb/devices/1-1/bDeviceClass"), "09\n");
    assert_eq!(w.text(pid, "/sys/bus/usb/devices/1-1/maxchild"), "8\n");
    assert_eq!(w.text(pid, "/sys/bus/usb/devices/1-1/version"), " 1.10\n");
    // Root hubs: the Linux Foundation's ids, devnum 1, devpath 0.
    for (b, product, speed, version, proto) in
        [("1", "0002", "480", " 2.00", "01"), ("2", "0003", "5000", " 3.00", "03")]
    {
        let r = format!("/sys/bus/usb/devices/usb{b}");
        assert_eq!(w.text(pid, &format!("{r}/idVendor")), "1d6b\n");
        assert_eq!(w.text(pid, &format!("{r}/idProduct")), format!("{product}\n"));
        assert_eq!(w.text(pid, &format!("{r}/speed")), format!("{speed}\n"));
        assert_eq!(w.text(pid, &format!("{r}/version")), format!("{version}\n"));
        assert_eq!(w.text(pid, &format!("{r}/bDeviceProtocol")), format!("{proto}\n"));
        assert_eq!(w.text(pid, &format!("{r}/bDeviceClass")), "09\n");
        assert_eq!(w.text(pid, &format!("{r}/devnum")), "1\n");
        assert_eq!(w.text(pid, &format!("{r}/devpath")), "0\n");
        assert_eq!(w.text(pid, &format!("{r}/busnum")), format!("{b}\n"));
        assert_eq!(w.text(pid, &format!("{r}/maxchild")), "4\n");
        assert_eq!(w.text(pid, &format!("{r}/product")), "xHCI Host Controller\n");
        assert_eq!(w.text(pid, &format!("{r}/{b}-0:1.0/bInterfaceClass")), "09\n");
    }
    // Read-only, Linux modes, and never a serial number.
    for f in [
        "/sys/bus/usb/devices/1-1.1/idVendor",
        "/sys/bus/usb/devices/usb1/product",
        "/sys/bus/usb/devices/1-1.1:1.0/bInterfaceClass",
    ] {
        assert_eq!(w.open(pid, f, O_WRONLY), -EACCES, "{f}");
        assert_eq!(w.stat_of(pid, f), Ok((0o100444, 4096)), "{f}");
    }
    for d in ["/sys/bus/usb", "/sys/bus/usb/devices", "/sys/bus/usb/devices/1-1.1", "/sys/bus/usb/devices/1-1.1:1.0"] {
        assert_eq!(w.stat_of(pid, d).map(|(m, _)| m), Ok(0o040555), "{d}");
    }
    for missing in [
        "/sys/bus/usb/devices/1-1.1/serial",
        "/sys/bus/usb/devices/usb1/serial",
        "/sys/bus/usb/devices/1-1.3",
        "/sys/bus/usb/devices/1-1.1:1.1",
        "/sys/bus/usb/devices/1-1.1:1.0/serial",
        "/sys/bus/usb/devices/1-1.1/1-1.2:1.0",
        "/sys/bus/usb/devices/usb3",
    ] {
        assert_eq!(w.open(pid, missing, 0), -ENOENT, "{missing}");
    }
    w.exit(pid, 0);
    w.l.reap(pid);
    w.assert_no_leaks();
}

#[test]
fn sys_bus_usb_follows_hot_plug_and_shows_what_a_device_describes() {
    let mut w = world();
    let pid = w.start("/bin/prog", &["prog"], rw());
    w.h.usb = usb_tree(true);
    let fd = w.open(pid, "/sys/bus/usb/devices/1-1.1/product", 0);
    assert!(fd >= 0);
    // Unplugged: its entries go; an attribute opened before keeps its text.
    w.h.usb = usb_tree(false);
    let names = w.ls(pid, "/sys/bus/usb/devices");
    assert!(!names.iter().any(|n| n.starts_with("1-1.1")), "{names:?}");
    assert!(names.iter().any(|n| n == "1-1.2"));
    assert_eq!(w.open(pid, "/sys/bus/usb/devices/1-1.1", O_DIRECTORY), -ENOENT);
    assert_eq!(w.stat_of(pid, "/sys/bus/usb/devices/1-1.1/idVendor"), Err(-ENOENT));
    let buf = w.scratch(pid, 64);
    assert_eq!(w.call(pid, nr::READ, &[fd as u64, buf, 64]), 18);
    assert_eq!(w.peek(pid, buf, 18), b"QEMU USB Keyboard\n");
    assert_eq!(w.call(pid, nr::CLOSE, &[fd as u64]), 0);
    // Plugged in again (a new devnum, as Linux numbers it).
    let mut t = usb_tree(true);
    t.devices[1].devnum = 5;
    w.h.usb = t;
    assert_eq!(w.text(pid, "/sys/bus/usb/devices/1-1.1/devnum"), "5\n");

    // A device the kernel gave up before its configuration was read, with
    // no strings: no manufacturer / product files, no interfaces, empty
    // configuration attributes (Linux's unconfigured device).
    let bare = UsbDevice {
        busnum: 2,
        path: vec![3],
        devnum: 2,
        speed: UsbSpeed::Super,
        vendor: 0x0781,
        product: 0x5581,
        release: 0x0100,
        usb: 0x0320,
        max_packet0: 9,
        configurations: 1,
        interfaces: vec![UsbInterface { number: 0, endpoints: 2, class: 8, subclass: 6, protocol: 0x50 }],
        ..Default::default()
    };
    w.h.usb.devices.push(bare);
    let d = "/sys/bus/usb/devices/2-3";
    assert!(!w.ls(pid, d).iter().any(|n| n == "manufacturer" || n == "product" || n.contains(':')));
    assert_eq!(w.open(pid, &format!("{d}/product"), 0), -ENOENT);
    assert_eq!(w.text(pid, &format!("{d}/bConfigurationValue")), "\n");
    assert_eq!(w.text(pid, &format!("{d}/bNumInterfaces")), "\n");
    assert_eq!(w.text(pid, &format!("{d}/speed")), "5000\n");
    assert_eq!(w.text(pid, &format!("{d}/version")), " 3.20\n");
    assert_eq!(w.text(pid, &format!("{d}/idVendor")), "0781\n");
    assert_eq!(w.open(pid, "/sys/bus/usb/devices/2-3:0.0", 0), -ENOENT);
    // Speeds as Linux prints them.
    for (s, want) in [
        (UsbSpeed::Low, "1.5"),
        (UsbSpeed::Full, "12"),
        (UsbSpeed::High, "480"),
        (UsbSpeed::Super, "5000"),
        (UsbSpeed::SuperPlus, "10000"),
        (UsbSpeed::Unknown, "unknown"),
    ] {
        assert_eq!(s.linux(), want);
    }
    w.exit(pid, 0);
    w.l.reap(pid);
    w.assert_no_leaks();
}

#[test]
fn root_hub_bcd_device_is_the_reported_release() {
    let mut parts = crate::procfs::RELEASE.split(['.', '-']);
    let major: u16 = parts.next().unwrap().parse().unwrap();
    let minor: u16 = parts.next().unwrap().parse().unwrap();
    let bus = UsbBus { busnum: 1, usb3: false, speed: UsbSpeed::High, ports: 2 };
    let mut w = world();
    let pid = w.start("/bin/prog", &["prog"], Rights::READ);
    w.h.usb = UsbTree { buses: vec![bus], devices: Vec::new() };
    let bcd = |v: u16| (v / 10) << 4 | (v % 10);
    assert_eq!(w.text(pid, "/sys/bus/usb/devices/usb1/bcdDevice"), format!("{:04x}\n", bcd(major) << 8 | bcd(minor)));
    w.exit(pid, 0);
    w.l.reap(pid);
    w.assert_no_leaks();
}
