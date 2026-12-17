//! `lxtest usb [EXPECT...]`: `/sys/bus/usb/devices` from Ring 3, read as a
//! Linux tool reads it (issue #25).
//!
//! Every listing is checked for Linux's rules: a root hub `usbB` per bus
//! (Linux Foundation ids, devnum 1, devpath 0), devices named `B-P[.P...]`
//! whose `busnum` / `devpath` match the name and whose parent (root hub or
//! hub, with enough ports) is listed, `devnum` unique per bus, interfaces
//! `B-P...:C.I` of a listed device's active configuration, every attribute
//! in Linux's format, no `serial` anywhere, and writes refused.
//!
//! The kernel passes what QEMU's command line put on the bus, each as
//! `NAME=VID:PID:CLASS:SPEED:IFACES:PRODUCT` (`IFACES` is `CC/SS/PP[,...]`
//! or `-`, `PRODUCT` may be empty), or `!NAME` for an entry that must be
//! absent (a device unplugged over QMP).

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::ErrorKind;

const DEVICES: &str = "/sys/bus/usb/devices";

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

/// An attribute without its newline.
fn attr(entry: &str, name: &str) -> Result<String, String> {
    let s = read(&format!("{DEVICES}/{entry}/{name}"))?;
    let t = s.strip_suffix('\n').ok_or_else(|| format!("{entry}/{name}: {s:?} has no newline"))?;
    Ok(t.to_string())
}

fn names(path: &str) -> Result<Vec<String>, String> {
    let mut v: Vec<String> = fs::read_dir(path)
        .map_err(|e| format!("{path}: {e}"))?
        .map(|e| e.map(|e| e.file_name().to_string_lossy().into_owned()).map_err(|e| format!("{path}: {e}")))
        .collect::<Result<_, _>>()?;
    v.sort();
    Ok(v)
}

fn hex(s: &str, digits: usize) -> bool {
    s.len() == digits && s.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

/// A device's (bus, devpath) from its name: `usbB` is (B, "0").
fn place(name: &str) -> Option<(u32, String)> {
    if let Some(b) = name.strip_prefix("usb") {
        return Some((b.parse().ok()?, "0".into()));
    }
    let (b, path) = name.split_once('-')?;
    let ok = !path.is_empty() && path.split('.').all(|p| p.parse::<u8>().is_ok_and(|p| (1..=31).contains(&p)));
    ok.then(|| Some((b.parse().ok()?, path.to_string())))?
}

const DEVICE_ATTRS: [&str; 18] = [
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

/// One device's checks; its (bus, devnum) and its line for the log.
fn device(name: &str) -> Result<((u32, u32), String), String> {
    let (bus, devpath) = place(name).ok_or_else(|| format!("{name}: not a USB device name"))?;
    let files = names(&format!("{DEVICES}/{name}"))?;
    for a in DEVICE_ATTRS {
        check!(files.iter().any(|f| f == a), "{name}: no {a} in {files:?}");
    }
    check!(!files.iter().any(|f| f == "serial"), "{name}: a serial number is exposed");
    let a = |n: &str| attr(name, n);
    let (vid, pid) = (a("idVendor")?, a("idProduct")?);
    check!(hex(&vid, 4) && hex(&pid, 4) && hex(&a("bcdDevice")?, 4), "{name}: ids {vid:?}:{pid:?}");
    for c in ["bDeviceClass", "bDeviceSubClass", "bDeviceProtocol"] {
        check!(hex(&a(c)?, 2), "{name}/{c}: {:?}", a(c)?);
    }
    check!(a("busnum")? == bus.to_string(), "{name}: busnum {:?}", a("busnum")?);
    check!(a("devpath")? == devpath, "{name}: devpath {:?}", a("devpath")?);
    let devnum: u32 = a("devnum")?.parse().map_err(|e| format!("{name}: devnum: {e}"))?;
    check!((1..=127).contains(&devnum), "{name}: devnum {devnum}");
    check!((devnum == 1) == name.starts_with("usb"), "{name}: devnum {devnum}");
    let speed = a("speed")?;
    check!(matches!(&*speed, "1.5" | "12" | "480" | "5000" | "10000" | "20000"), "{name}: speed {speed:?}");
    let version = a("version")?;
    check!(
        version.len() == 5
            && version.as_bytes()[2] == b'.'
            && matches!(version.trim(), "1.00" | "1.10" | "2.00" | "2.01" | "2.10" | "3.00" | "3.10" | "3.20"),
        "{name}: version {version:?}"
    );
    let config = a("bConfigurationValue")?;
    // Interfaces: those of the active configuration, nothing else.
    let ifaces: Vec<&String> = files.iter().filter(|f| f.contains(':')).collect();
    // A root hub's interfaces are `B-0:C.I`.
    let mine = if name.starts_with("usb") { format!("{bus}-0") } else { name.to_string() };
    for i in &ifaces {
        let (owner, ci) = i.split_once(':').ok_or("unreachable")?;
        check!(owner == mine, "{name}: interface {i} of another device");
        let (c, _) = ci.split_once('.').ok_or_else(|| format!("{i}: no interface number"))?;
        check!(c == config, "{i}: configuration {c}, active {config:?}");
    }
    if config.is_empty() {
        check!(ifaces.is_empty(), "{name}: interfaces without a configuration");
    } else {
        let n: usize = a("bNumInterfaces")?.trim().parse().map_err(|e| format!("{name}: bNumInterfaces: {e}"))?;
        check!(n == ifaces.len(), "{name}: bNumInterfaces {n}, {} listed", ifaces.len());
        check!(a("bMaxPower")?.ends_with("mA"), "{name}: bMaxPower {:?}", a("bMaxPower")?);
    }
    if name.starts_with("usb") {
        check!(vid == "1d6b" && matches!(&*pid, "0002" | "0003"), "{name}: root hub ids {vid}:{pid}");
        check!(a("bDeviceClass")? == "09", "{name}: root hub class");
    }
    // Read-only.
    let probe = format!("{DEVICES}/{name}/idVendor");
    match OpenOptions::new().write(true).open(&probe) {
        Err(e) if e.kind() == ErrorKind::PermissionDenied => {}
        r => return Err(format!("{probe}: opened for writing: {r:?}")),
    }
    let product = files.iter().any(|f| f == "product").then(|| a("product")).transpose()?;
    let line = format!(
        "{name} {vid}:{pid} class {} {speed} Mb/s devnum {devnum}{}",
        a("bDeviceClass")?,
        product.map(|p| format!(" \"{p}\"")).unwrap_or_default()
    );
    Ok(((bus, devnum), line))
}

/// The class triple of interface `entry`, checking its attributes.
fn interface(entry: &str) -> Result<String, String> {
    let a = |n: &str| attr(entry, n);
    check!(hex(&a("bInterfaceNumber")?, 2) && hex(&a("bNumEndpoints")?, 2), "{entry}: number / endpoints");
    check!(a("bAlternateSetting")? == " 0", "{entry}: bAlternateSetting {:?}", a("bAlternateSetting")?);
    let n = u8::from_str_radix(&a("bInterfaceNumber")?, 16).map_err(|e| e.to_string())?;
    check!(entry.ends_with(&format!(".{n}")), "{entry}: bInterfaceNumber {n:02x}");
    let mut class = Vec::new();
    for c in ["bInterfaceClass", "bInterfaceSubClass", "bInterfaceProtocol"] {
        let v = a(c)?;
        check!(hex(&v, 2), "{entry}/{c}: {v:?}");
        class.push(v);
    }
    check!(!names(&format!("{DEVICES}/{entry}"))?.iter().any(|f| f == "serial"), "{entry}: serial");
    Ok(class.join("/"))
}

fn expect(listed: &[String], spec: &str) -> Result<(), String> {
    if let Some(name) = spec.strip_prefix('!') {
        check!(
            !listed.iter().any(|n| n == name || n.starts_with(&format!("{name}:"))),
            "{name} still listed after unplug"
        );
        check!(fs::metadata(format!("{DEVICES}/{name}")).is_err(), "{name} still opens after unplug");
        return Ok(());
    }
    let (name, want) = spec.split_once('=').ok_or_else(|| format!("bad expectation {spec:?}"))?;
    let w: Vec<&str> = want.splitn(6, ':').collect();
    let [vid, pid, class, speed, ifaces, product] = w[..] else { return Err(format!("bad expectation {spec:?}")) };
    check!(listed.iter().any(|n| n == name), "{name} not in {listed:?}");
    let a = |n: &str| attr(name, n);
    check!(
        a("idVendor")? == vid && a("idProduct")? == pid,
        "{name}: {}:{}, QEMU's is {vid}:{pid}",
        a("idVendor")?,
        a("idProduct")?
    );
    check!(a("bDeviceClass")? == class, "{name}: class {}, want {class}", a("bDeviceClass")?);
    check!(a("speed")? == speed, "{name}: speed {}, want {speed}", a("speed")?);
    if !product.is_empty() {
        check!(a("product")? == product, "{name}: product {:?}, want {product:?}", a("product")?);
    }
    if ifaces != "-" {
        let config = a("bConfigurationValue")?;
        // A root hub's interfaces are `B-0:C.I`.
        let owner = match name.strip_prefix("usb") {
            Some(bus) => format!("{bus}-0"),
            None => name.to_string(),
        };
        for (n, want) in ifaces.split(',').enumerate() {
            let entry = format!("{owner}:{config}.{n}");
            check!(listed.contains(&entry), "{entry} not listed");
            let got = interface(&entry)?;
            check!(got == want, "{entry}: {got}, want {want}");
            // The same directory inside the device's.
            check!(
                names(&format!("{DEVICES}/{name}/{entry}"))? == names(&format!("{DEVICES}/{entry}"))?,
                "{name}/{entry} differs from {entry}"
            );
        }
    }
    Ok(())
}

fn listing(expects: &[String]) -> Outcome {
    check!(names("/sys/bus")?.iter().any(|b| b == "usb"), "/sys/bus has no usb");
    let listed = names(DEVICES)?;
    let devices: Vec<&String> = listed.iter().filter(|n| !n.contains(':')).collect();
    check!(devices.iter().any(|d| d.starts_with("usb")), "no root hub in {listed:?}");
    let mut numbers: BTreeMap<(u32, u32), String> = BTreeMap::new();
    let mut lines = Vec::new();
    for d in &devices {
        let (key, line) = device(d)?;
        if let Some(other) = numbers.insert(key, d.to_string()) {
            return Err(format!("{d} and {other} share bus {} devnum {}", key.0, key.1));
        }
        lines.push(line);
        // Its parent is listed and has the port.
        if let Some((bus, path)) = d.split_once('-') {
            let (parent, port) = match path.rsplit_once('.') {
                Some((up, p)) => (format!("{bus}-{up}"), p),
                None => (format!("usb{bus}"), path),
            };
            check!(listed.contains(&parent), "{d}: parent {parent} not listed");
            let max: u32 = attr(&parent, "maxchild")?.parse().map_err(|e| format!("{parent}: maxchild: {e}"))?;
            let port: u32 = port.parse().map_err(|e| format!("{d}: {e}"))?;
            check!(port <= max, "{d}: port {port} on {parent} with {max} ports");
        }
    }
    for i in listed.iter().filter(|n| n.contains(':')) {
        let (owner, _) = i.split_once(':').ok_or("unreachable")?;
        let owner = match owner.strip_suffix("-0") {
            Some(bus) => format!("usb{bus}"),
            None => owner.to_string(),
        };
        check!(devices.iter().any(|d| **d == owner), "{i}: device {owner} not listed");
        interface(i)?;
    }
    for e in expects {
        expect(&listed, e)?;
    }
    Ok(format!("{} entries: {}", listed.len(), lines.join("; ")))
}

pub fn run(args: &[String]) -> i32 {
    match listing(args) {
        Ok(detail) => {
            println!("lxtest: usb: {detail}");
            println!("lxtest: usb OK");
            0
        }
        Err(e) => {
            println!("lxtest: usb FAILED: {e}");
            1
        }
    }
}
