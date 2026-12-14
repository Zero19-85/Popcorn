//! `lxtest sysinfo BRAND MAC SECTORS NIC_PCI XHCI_PCI` and `lxtest sysinfo
//! ro`: the hardware inventory a Linux program reads, from Ring 3. The
//! kernel passes what it knows independently (the CPUID brand string, the
//! NIC's MAC, namespace 1's size in 512-byte sectors, the PCI addresses of
//! the virtio-net and xHCI functions); this checks `/proc/cpuinfo` and `/sys`
//! against it and that every node refuses writes. `ro` (a process that may
//! not write the volume) checks that the NVMe serial number is withheld.

use std::fs;
use std::io::ErrorKind;

type Outcome = Result<String, String>;

macro_rules! check {
    ($cond:expr, $($fmt:tt)+) => {
        if !$cond {
            return Err(format!($($fmt)+));
        }
    };
}

fn read(path: &str) -> Result<String, String> {
    fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))
}

fn names(path: &str) -> Result<Vec<String>, String> {
    let mut v: Vec<String> = fs::read_dir(path)
        .map_err(|e| format!("{path}: {e}"))?
        .map(|e| e.map(|e| e.file_name().to_string_lossy().into_owned()).map_err(|e| format!("{path}: {e}")))
        .collect::<Result<_, _>>()?;
    v.sort();
    Ok(v)
}

/// `EACCES` / `EPERM`.
fn refused(e: &std::io::Error) -> bool {
    e.kind() == ErrorKind::PermissionDenied || matches!(e.raw_os_error(), Some(1 | 13))
}

pub fn run(args: &[String]) -> i32 {
    let r = match args {
        [ro] if ro == "ro" => read_only(),
        [brand, mac, sectors, nic, xhci] => full(brand, mac, sectors, nic, xhci),
        _ => Err("usage: lxtest sysinfo BRAND MAC SECTORS NIC_PCI XHCI_PCI | ro".into()),
    };
    match r {
        Ok(detail) => {
            println!("lxtest: sysinfo: {detail}");
            println!("lxtest: sysinfo OK");
            0
        }
        Err(e) => {
            println!("lxtest: sysinfo FAILED: {e}");
            1
        }
    }
}

fn full(brand: &str, mac: &str, sectors: &str, nic: &str, xhci: &str) -> Outcome {
    // /proc/cpuinfo: one block per online CPU, the CPUID brand string.
    let info = read("/proc/cpuinfo")?;
    let online = read("/sys/devices/system/cpu/online")?;
    let cpus = match online.trim().split_once('-') {
        Some((a, b)) => {
            b.parse::<usize>().map_err(|e| e.to_string())? - a.parse::<usize>().map_err(|e| e.to_string())? + 1
        }
        None => 1,
    };
    let blocks: Vec<&str> = info.split("\n\n").filter(|b| !b.trim().is_empty()).collect();
    check!(blocks.len() == cpus, "{} cpuinfo blocks for {cpus} online CPUs", blocks.len());
    for (i, b) in blocks.iter().enumerate() {
        let field = |name: &str| {
            b.lines()
                .find_map(|l| l.split_once(':').filter(|(k, _)| k.trim() == name).map(|(_, v)| v.trim().to_string()))
        };
        check!(field("processor").as_deref() == Some(&*i.to_string()), "block {i}: processor {:?}", field("processor"));
        check!(
            field("model name").as_deref() == Some(brand),
            "cpu{i}: model name {:?}, CPUID says {brand:?}",
            field("model name")
        );
        for f in ["vendor_id", "cpu family", "model", "stepping", "physical id", "core id", "siblings", "cpu cores"] {
            check!(field(f).is_some(), "cpu{i}: no {f:?} in\n{b}");
        }
        let flags = field("flags").ok_or("no flags")?;
        let flags: Vec<&str> = flags.split(' ').collect();
        check!(flags.contains(&"sse2") && flags.contains(&"lm"), "cpu{i}: flags {flags:?}");
        // Ring 3 has no XSAVE state: AVX must not be advertised.
        for masked in ["avx", "avx2", "xsave", "osxsave", "fma", "fsgsbase"] {
            check!(!flags.contains(&masked), "cpu{i}: {masked} advertised but not enabled for Ring 3");
        }
    }
    // CPU topology and caches.
    let cpu_dirs = names("/sys/devices/system/cpu")?.into_iter().filter(|n| n.starts_with("cpu")).count();
    check!(cpu_dirs == cpus, "{cpu_dirs} cpuN directories for {cpus} CPUs");
    for i in 0..cpus {
        let t = format!("/sys/devices/system/cpu/cpu{i}/topology");
        for f in ["core_id", "physical_package_id", "thread_siblings_list", "core_cpus_list"] {
            read(&format!("{t}/{f}"))?;
        }
        let siblings = read(&format!("{t}/thread_siblings_list"))?;
        check!(siblings.contains(&i.to_string()), "cpu{i}: thread_siblings_list {siblings:?}");
    }
    let caches = names("/sys/devices/system/cpu/cpu0/cache")?;
    check!(!caches.is_empty(), "cpu0 has no cache directories");
    for c in &caches {
        let d = format!("/sys/devices/system/cpu/cpu0/cache/{c}");
        let level = read(&format!("{d}/level"))?;
        let kind = read(&format!("{d}/type"))?;
        let size = read(&format!("{d}/size"))?;
        let shared = read(&format!("{d}/shared_cpu_list"))?;
        check!(matches!(level.trim(), "1" | "2" | "3" | "4"), "{d}: level {level:?}");
        check!(matches!(kind.trim(), "Data" | "Instruction" | "Unified"), "{d}: type {kind:?}");
        check!(size.trim().ends_with('K'), "{d}: size {size:?}");
        check!(shared.starts_with('0'), "{d}: shared_cpu_list {shared:?} must include cpu0");
    }
    // PCI: every function has its ids; the NIC and the xHCI are there.
    let pci = names("/sys/bus/pci/devices")?;
    for f in &pci {
        for attr in ["vendor", "device", "class", "subsystem_vendor", "subsystem_device"] {
            let v = read(&format!("/sys/bus/pci/devices/{f}/{attr}"))?;
            check!(v.starts_with("0x"), "{f}/{attr}: {v:?}");
        }
    }
    let id = |f: &str, attr: &str| read(&format!("/sys/bus/pci/devices/{f}/{attr}")).map(|s| s.trim().to_string());
    check!(pci.iter().any(|f| f == nic), "virtio-net {nic} not in {pci:?}");
    check!(id(nic, "vendor")? == "0x1af4" && id(nic, "device")? == "0x1041", "{nic} is not virtio-net");
    check!(id(nic, "class")? == "0x020000", "{nic}: class {}", id(nic, "class")?);
    check!(pci.iter().any(|f| f == xhci), "xHCI {xhci} not in {pci:?}");
    check!(id(xhci, "class")? == "0x0c0330", "{xhci}: class {}", id(xhci, "class")?);
    // Net: eth0 is the NIC.
    check!(names("/sys/class/net")? == ["eth0"], "/sys/class/net: {:?}", names("/sys/class/net")?);
    let address = read("/sys/class/net/eth0/address")?;
    check!(address.trim() == mac, "eth0 address {address:?}, the NIC is {mac}");
    let state = read("/sys/class/net/eth0/operstate")?;
    check!(state.trim() == "up", "eth0 operstate {state:?}");
    check!(read("/sys/class/net/eth0/mtu")?.trim() == "1500", "eth0 mtu");
    read("/sys/class/net/eth0/speed")?;
    // NVMe: the controller holding the volume and its namespace.
    check!(names("/sys/class/nvme")? == ["nvme0"], "/sys/class/nvme: {:?}", names("/sys/class/nvme")?);
    let model = read("/sys/class/nvme/nvme0/model")?;
    let serial = read("/sys/class/nvme/nvme0/serial")?;
    read("/sys/class/nvme/nvme0/firmware_rev")?;
    check!(!model.trim().is_empty() && !serial.trim().is_empty(), "nvme0 model {model:?} serial {serial:?}");
    let size = read("/sys/block/nvme0n1/size")?;
    check!(size.trim() == sectors, "nvme0n1 size {size:?}, namespace 1 has {sectors} sectors");
    // Input devices.
    check!(read("/sys/class/input/event0/device/name")?.contains("Keyboard"), "event0 name");
    // Read-only, all of it.
    let writable = [
        "/proc/cpuinfo".to_string(),
        "/sys/devices/system/cpu/online".into(),
        "/sys/devices/system/cpu/cpu0/topology/core_id".into(),
        format!("/sys/bus/pci/devices/{nic}/vendor"),
        "/sys/class/net/eth0/address".into(),
        "/sys/class/nvme/nvme0/serial".into(),
        "/sys/block/nvme0n1/size".into(),
    ];
    for p in &writable {
        match fs::OpenOptions::new().write(true).open(p) {
            Ok(_) => return Err(format!("{p} opened for writing")),
            Err(e) if refused(&e) => {}
            Err(e) => return Err(format!("{p}: write open failed with {e}, not EACCES/EPERM")),
        }
    }
    check!(fs::write("/sys/class/net/eth0/new", b"x").is_err(), "created a file in /sys");
    Ok(format!(
        "{} CPU(s) '{brand}', {} cache level(s) on cpu0, {} PCI function(s) (virtio-net {nic}, xHCI {xhci}), eth0 {mac} up, nvme0n1 {sectors} sectors, {} nodes refuse writes",
        cpus,
        caches.len(),
        pci.len(),
        writable.len()
    ))
}

fn read_only() -> Outcome {
    let model = read("/sys/class/nvme/nvme0/model")?;
    match fs::read_to_string("/sys/class/nvme/nvme0/serial") {
        Ok(s) => return Err(format!("a read-only process read the NVMe serial {s:?}")),
        Err(e) if e.raw_os_error() == Some(13) => {}
        Err(e) => return Err(format!("serial: {e}, want EACCES")),
    }
    check!(names("/sys/class/nvme/nvme0")?.iter().any(|n| n == "serial"), "serial not listed");
    read("/sys/class/net/eth0/address")?;
    Ok(format!("read-only process: nvme0 model '{}' readable, serial refused (EACCES)", model.trim()))
}
