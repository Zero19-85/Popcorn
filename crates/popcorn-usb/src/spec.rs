//! xHCI 1.2 and USB 2.0/3.x encodings: registers, TRBs, contexts and
//! descriptors.

/// Capability registers (offsets from BAR 0).
pub mod cap {
    /// CAPLENGTH (bits 7:0) | HCIVERSION (bits 31:16).
    pub const CAPLENGTH: u64 = 0x00;
    /// Structural parameters 1: MaxSlots 7:0, MaxIntrs 18:8, MaxPorts 31:24.
    pub const HCSPARAMS1: u64 = 0x04;
    /// Structural parameters 2: scratchpad counts.
    pub const HCSPARAMS2: u64 = 0x08;
    /// Capability parameters 1: AC64 0, CSZ 2, xECP 31:16 (dwords).
    pub const HCCPARAMS1: u64 = 0x10;
    /// Doorbell array offset.
    pub const DBOFF: u64 = 0x14;
    /// Runtime registers offset.
    pub const RTSOFF: u64 = 0x18;

    /// 64-bit addressing.
    pub const AC64: u32 = 1 << 0;
    /// 64-byte contexts.
    pub const CSZ: u32 = 1 << 2;
    /// Port power control.
    pub const PPC: u32 = 1 << 3;

    /// Scratchpad buffers the controller needs (HCSPARAMS2).
    pub const fn scratchpads(hcs2: u32) -> u32 {
        (((hcs2 >> 21) & 0x1f) << 5) | ((hcs2 >> 27) & 0x1f)
    }
}

/// Operational registers (offsets from CAPLENGTH).
pub mod op {
    /// USB command.
    pub const USBCMD: u64 = 0x00;
    /// USB status.
    pub const USBSTS: u64 = 0x04;
    /// Supported page sizes (bit 0 = 4 KiB).
    pub const PAGESIZE: u64 = 0x08;
    /// Device notification control.
    pub const DNCTRL: u64 = 0x14;
    /// Command ring control (64-bit).
    pub const CRCR: u64 = 0x18;
    /// Device context base address array pointer (64-bit).
    pub const DCBAAP: u64 = 0x30;
    /// Configure: MaxSlotsEn 7:0.
    pub const CONFIG: u64 = 0x38;
    /// First port register set.
    pub const PORTS: u64 = 0x400;
    /// Bytes per port register set.
    pub const PORT_STRIDE: u64 = 0x10;

    /// USBCMD: run/stop.
    pub const CMD_RS: u32 = 1 << 0;
    /// USBCMD: host controller reset.
    pub const CMD_HCRST: u32 = 1 << 1;
    /// USBCMD: interrupter enable.
    pub const CMD_INTE: u32 = 1 << 2;
    /// USBCMD: host system error enable.
    pub const CMD_HSEE: u32 = 1 << 3;

    /// USBSTS: halted.
    pub const STS_HCH: u32 = 1 << 0;
    /// USBSTS: host system error (RW1C).
    pub const STS_HSE: u32 = 1 << 2;
    /// USBSTS: event interrupt (RW1C).
    pub const STS_EINT: u32 = 1 << 3;
    /// USBSTS: port change detect (RW1C).
    pub const STS_PCD: u32 = 1 << 4;
    /// USBSTS: controller not ready.
    pub const STS_CNR: u32 = 1 << 11;
    /// USBSTS: host controller error.
    pub const STS_HCE: u32 = 1 << 12;

    /// CRCR: ring cycle state.
    pub const CRCR_RCS: u64 = 1 << 0;
}

/// PORTSC bits.
pub mod port {
    /// Current connect status (RO).
    pub const CCS: u32 = 1 << 0;
    /// Port enabled (RW1C: writing 1 disables the port).
    pub const PED: u32 = 1 << 1;
    /// Port reset (RW1S).
    pub const PR: u32 = 1 << 4;
    /// Port power.
    pub const PP: u32 = 1 << 9;
    /// Connect status change (RW1C).
    pub const CSC: u32 = 1 << 17;
    /// Port enabled change (RW1C).
    pub const PEC: u32 = 1 << 18;
    /// Warm port reset change (RW1C).
    pub const WRC: u32 = 1 << 19;
    /// Over-current change (RW1C).
    pub const OCC: u32 = 1 << 20;
    /// Port reset change (RW1C).
    pub const PRC: u32 = 1 << 21;
    /// Port link state change (RW1C).
    pub const PLC: u32 = 1 << 22;
    /// Port config error change (RW1C).
    pub const CEC: u32 = 1 << 23;
    /// Every RW1C change bit.
    pub const CHANGES: u32 = CSC | PEC | WRC | OCC | PRC | PLC | CEC;
    /// Bits that keep their value when written back (PP, PIC, wake enables).
    pub const PRESERVE: u32 = PP | (3 << 14) | (7 << 25);
    /// Warm port reset (USB3, RW1S).
    pub const WPR: u32 = 1 << 31;

    /// Port speed ID (default PSI: 1 full, 2 low, 3 high, 4 super, 5 super+).
    pub const fn speed(sc: u32) -> u8 {
        ((sc >> 10) & 0xf) as u8
    }

    /// Link state.
    pub const fn link_state(sc: u32) -> u8 {
        ((sc >> 5) & 0xf) as u8
    }

    /// A PORTSC value that changes nothing when written (no RW1C/RW1S bit,
    /// PED clear), plus `set`.
    pub const fn neutral(sc: u32, set: u32) -> u32 {
        (sc & PRESERVE) | set
    }
}

/// Runtime registers (offsets from RTSOFF).
pub mod rt {
    /// Interrupter register set `i`.
    pub const fn ir(i: u64) -> u64 {
        0x20 + 32 * i
    }
    /// Interrupter management: IP 0 (RW1C), IE 1.
    pub const IMAN: u64 = 0x00;
    /// Interrupter moderation (250 ns units).
    pub const IMOD: u64 = 0x04;
    /// Event ring segment table size.
    pub const ERSTSZ: u64 = 0x08;
    /// Event ring segment table base (64-bit; writing it starts the ring).
    pub const ERSTBA: u64 = 0x10;
    /// Event ring dequeue pointer (64-bit): EHB bit 3 (RW1C).
    pub const ERDP: u64 = 0x18;

    /// IMAN: interrupt pending.
    pub const IMAN_IP: u32 = 1 << 0;
    /// IMAN: interrupt enable.
    pub const IMAN_IE: u32 = 1 << 1;
    /// ERDP: event handler busy.
    pub const ERDP_EHB: u64 = 1 << 3;
}

/// Extended capabilities (xECP list).
pub mod ext {
    /// USB Legacy Support.
    pub const LEGACY: u8 = 1;
    /// Supported Protocol.
    pub const PROTOCOL: u8 = 2;
    /// USBLEGSUP: HC BIOS owned semaphore.
    pub const BIOS_OWNED: u32 = 1 << 16;
    /// USBLEGSUP: HC OS owned semaphore.
    pub const OS_OWNED: u32 = 1 << 24;
    /// USBLEGCTLSTS: the SMI enables cleared on handoff (Linux's mask:
    /// everything outside it is kept).
    pub const SMI_KEEP: u32 = (0x7 << 1) | (0xff << 5) | (0x7 << 17);
    /// USBLEGCTLSTS: the RW1C SMI event bits.
    pub const SMI_EVENTS: u32 = 0x7 << 29;
}

/// TRB types (control bits 15:10).
pub mod trb {
    /// Normal (transfer).
    pub const NORMAL: u8 = 1;
    /// Setup stage.
    pub const SETUP: u8 = 2;
    /// Data stage.
    pub const DATA: u8 = 3;
    /// Status stage.
    pub const STATUS: u8 = 4;
    /// Link.
    pub const LINK: u8 = 6;
    /// Enable Slot command.
    pub const ENABLE_SLOT: u8 = 9;
    /// Disable Slot command.
    pub const DISABLE_SLOT: u8 = 10;
    /// Address Device command.
    pub const ADDRESS_DEVICE: u8 = 11;
    /// Configure Endpoint command.
    pub const CONFIGURE_ENDPOINT: u8 = 12;
    /// Evaluate Context command.
    pub const EVALUATE_CONTEXT: u8 = 13;
    /// Reset Endpoint command.
    pub const RESET_ENDPOINT: u8 = 14;
    /// Set TR Dequeue Pointer command.
    pub const SET_TR_DEQUEUE: u8 = 16;
    /// No Op command.
    pub const NOOP_CMD: u8 = 23;
    /// Transfer event.
    pub const TRANSFER_EVENT: u8 = 32;
    /// Command completion event.
    pub const COMMAND_COMPLETION: u8 = 33;
    /// Port status change event.
    pub const PORT_STATUS_CHANGE: u8 = 34;
    /// Host controller event.
    pub const HOST_CONTROLLER: u8 = 37;

    /// Cycle bit.
    pub const CYCLE: u32 = 1 << 0;
    /// Link: toggle cycle.
    pub const TOGGLE: u32 = 1 << 1;
    /// Interrupt on short packet.
    pub const ISP: u32 = 1 << 2;
    /// Interrupt on completion.
    pub const IOC: u32 = 1 << 5;
    /// Immediate data (setup stage).
    pub const IDT: u32 = 1 << 6;
    /// Data / status stage direction IN.
    pub const DIR_IN: u32 = 1 << 16;

    /// The type field of a control word.
    pub const fn kind(control: u32) -> u8 {
        ((control >> 10) & 0x3f) as u8
    }
    /// The type field for a control word.
    pub const fn with_kind(kind: u8) -> u32 {
        (kind as u32) << 10
    }
    /// Slot ID field (bits 31:24) of a control word.
    pub const fn slot(control: u32) -> u8 {
        (control >> 24) as u8
    }
    /// Endpoint ID field (bits 20:16) of a control word.
    pub const fn endpoint(control: u32) -> u8 {
        ((control >> 16) & 0x1f) as u8
    }
    /// Completion code (status bits 31:24).
    pub const fn code(status: u32) -> u8 {
        (status >> 24) as u8
    }
}

/// Completion codes.
pub mod cc {
    /// Success.
    pub const SUCCESS: u8 = 1;
    /// USB transaction error.
    pub const TRANSACTION: u8 = 4;
    /// Babble.
    pub const BABBLE: u8 = 3;
    /// Stall.
    pub const STALL: u8 = 6;
    /// Short packet.
    pub const SHORT_PACKET: u8 = 13;
    /// Event ring full.
    pub const EVENT_RING_FULL: u8 = 21;
}

/// A short name for completion code `c`.
pub fn completion_name(c: u8) -> &'static str {
    match c {
        0 => "invalid",
        1 => "success",
        2 => "data buffer error",
        3 => "babble",
        4 => "USB transaction error",
        5 => "TRB error",
        6 => "stall",
        7 => "resource error",
        8 => "bandwidth error",
        9 => "no slots available",
        10 => "invalid stream type",
        11 => "slot not enabled",
        12 => "endpoint not enabled",
        13 => "short packet",
        17 => "parameter error",
        19 => "context state error",
        21 => "event ring full",
        24 => "command ring stopped",
        25 => "command aborted",
        26 => "stopped",
        _ => "other error",
    }
}

/// One 16-byte TRB.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Trb {
    /// Parameter (bytes 0..8).
    pub param: u64,
    /// Status (bytes 8..12).
    pub status: u32,
    /// Control (bytes 12..16), including the cycle bit.
    pub control: u32,
}

impl Trb {
    /// TRB type.
    pub const fn kind(&self) -> u8 {
        trb::kind(self.control)
    }
}

/// Root-port / device speeds (default protocol speed IDs).
pub mod speed {
    /// Full speed (12 Mb/s).
    pub const FULL: u8 = 1;
    /// Low speed (1.5 Mb/s).
    pub const LOW: u8 = 2;
    /// High speed (480 Mb/s).
    pub const HIGH: u8 = 3;
    /// SuperSpeed (5 Gb/s).
    pub const SUPER: u8 = 4;
    /// SuperSpeedPlus (10 Gb/s+).
    pub const SUPER_PLUS: u8 = 5;

    /// Name of speed `s`.
    pub const fn name(s: u8) -> &'static str {
        match s {
            FULL => "full-speed",
            LOW => "low-speed",
            HIGH => "high-speed",
            SUPER => "SuperSpeed",
            SUPER_PLUS => "SuperSpeed+",
            _ => "unknown-speed",
        }
    }

    /// Default control endpoint packet size before the device descriptor
    /// is read.
    pub const fn ep0_packet(s: u8) -> u16 {
        match s {
            LOW | FULL => 8,
            HIGH => 64,
            _ => 512,
        }
    }

    /// Whether the speed is SuperSpeed or faster.
    pub const fn is_super(s: u8) -> bool {
        s >= SUPER
    }
}

/// Endpoint context types.
pub mod ep_type {
    /// Interrupt IN.
    pub const INTERRUPT_IN: u32 = 7;
    /// Control (bidirectional).
    pub const CONTROL: u32 = 4;
}

/// Device contexts: slot context, endpoint contexts, input control
/// context. `size` is the context size (32 or 64 bytes, HCCPARAMS1.CSZ).
pub mod ctx {
    use super::ep_type;

    /// Slot context dwords for a device on root port `port`.
    pub fn slot(speed: u8, port: u8, entries: u8) -> [u32; 4] {
        [
            (u32::from(speed) << 20) | (u32::from(entries) << 27),
            u32::from(port) << 16,
            0, // interrupter target 0
            0,
        ]
    }

    /// Endpoint context dwords.
    ///
    /// `interval` is already in xHCI units (125 us * 2^interval).
    pub fn endpoint(kind: u32, max_packet: u16, burst: u8, interval: u8, dequeue: u64, avg_trb: u16) -> [u32; 8] {
        let esit = u32::from(max_packet) * (u32::from(burst) + 1);
        let periodic = kind != ep_type::CONTROL;
        [
            if periodic { (u32::from(interval) << 16) | ((esit >> 16) << 24) } else { 0 },
            (3 << 1) | (kind << 3) | (u32::from(burst) << 8) | (u32::from(max_packet) << 16),
            (dequeue as u32 & !0xf) | 1, // dequeue cycle state 1
            (dequeue >> 32) as u32,
            u32::from(avg_trb) | if periodic { (esit & 0xffff) << 16 } else { 0 },
            0,
            0,
            0,
        ]
    }

    /// The xHCI interval exponent for an interrupt endpoint's
    /// `bInterval` at device speed `speed` (Linux's rules: frames for
    /// low/full speed, 2^(n-1) microframes otherwise), clamped to the legal
    /// range.
    pub fn interval(speed: u8, b_interval: u8) -> u8 {
        if speed == super::speed::LOW || speed == super::speed::FULL {
            // bInterval frames (1 ms = 8 microframes) -> floor(log2).
            let uframes = u32::from(b_interval.max(1)) * 8;
            (31 - uframes.leading_zeros()).clamp(3, 10) as u8
        } else {
            b_interval.clamp(1, 16) - 1
        }
    }

    /// Endpoint ID (device context index) of endpoint address `addr`.
    pub const fn dci(addr: u8) -> u8 {
        let num = addr & 0xf;
        num * 2 + if addr & 0x80 != 0 { 1 } else { 0 }
    }
}

/// USB standard requests and descriptors.
pub mod usb {
    /// GET_DESCRIPTOR.
    pub const GET_DESCRIPTOR: u8 = 6;
    /// SET_CONFIGURATION.
    pub const SET_CONFIGURATION: u8 = 9;
    /// HID SET_IDLE.
    pub const SET_IDLE: u8 = 0x0a;
    /// HID SET_PROTOCOL.
    pub const SET_PROTOCOL: u8 = 0x0b;

    /// Device descriptor type.
    pub const DEVICE: u8 = 1;
    /// Configuration descriptor type.
    pub const CONFIGURATION: u8 = 2;
    /// String descriptor type.
    pub const STRING: u8 = 3;
    /// Interface descriptor type.
    pub const INTERFACE: u8 = 4;
    /// Endpoint descriptor type.
    pub const ENDPOINT: u8 = 5;
    /// SuperSpeed endpoint companion descriptor type.
    pub const SS_COMPANION: u8 = 48;
    /// HID class descriptor type (inside the configuration).
    pub const HID: u8 = 0x21;
    /// HID report descriptor type (`GET_DESCRIPTOR` to the interface).
    pub const REPORT: u8 = 0x22;

    /// Hub class.
    pub const CLASS_HUB: u8 = 9;
    /// HID class.
    pub const CLASS_HID: u8 = 3;

    /// A setup packet as the Setup TRB's immediate parameter.
    pub const fn setup(request_type: u8, request: u8, value: u16, index: u16, length: u16) -> u64 {
        (request_type as u64)
            | ((request as u64) << 8)
            | ((value as u64) << 16)
            | ((index as u64) << 32)
            | ((length as u64) << 48)
    }

    /// Name of a device / interface class.
    pub const fn class_name(class: u8) -> &'static str {
        match class {
            0x01 => "audio",
            0x02 => "communications",
            0x03 => "HID",
            0x06 => "imaging",
            0x07 => "printer",
            0x08 => "mass storage",
            0x09 => "hub",
            0x0a => "CDC data",
            0x0b => "smart card",
            0x0e => "video",
            0xe0 => "wireless",
            0xef => "misc",
            0xff => "vendor",
            _ => "device",
        }
    }
}

/// A parsed device descriptor (the fields the driver uses).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DeviceDescriptor {
    /// bcdUSB.
    pub usb: u16,
    /// Device class.
    pub class: u8,
    /// bMaxPacketSize0 (an exponent for SuperSpeed).
    pub max_packet0: u8,
    /// Vendor ID.
    pub vendor: u16,
    /// Product ID.
    pub product: u16,
    /// iManufacturer.
    pub manufacturer_string: u8,
    /// iProduct.
    pub product_string: u8,
    /// bNumConfigurations.
    pub configurations: u8,
}

impl DeviceDescriptor {
    /// Parse the 18-byte device descriptor.
    pub fn parse(b: &[u8]) -> Option<Self> {
        if b.len() < 18 || b[0] < 18 || b[1] != usb::DEVICE {
            return None;
        }
        Some(Self {
            usb: u16::from_le_bytes([b[2], b[3]]),
            class: b[4],
            max_packet0: b[7],
            vendor: u16::from_le_bytes([b[8], b[9]]),
            product: u16::from_le_bytes([b[10], b[11]]),
            manufacturer_string: b[14],
            product_string: b[15],
            configurations: b[17],
        })
    }

    /// Control endpoint packet size at `speed`.
    pub fn ep0_packet(&self, speed: u8) -> Option<u16> {
        if speed::is_super(speed) {
            // An exponent; 9 (512 bytes) is the only legal value.
            (self.max_packet0 == 9).then_some(512)
        } else {
            matches!(self.max_packet0, 8 | 16 | 32 | 64).then_some(u16::from(self.max_packet0))
        }
    }
}

/// An interrupt-IN endpoint of a HID interface: a boot keyboard or mouse,
/// or a report-protocol interface (`protocol` 0; read through its report
/// descriptor).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BootInterface {
    /// Interface number.
    pub interface: u8,
    /// Alternate setting.
    pub alternate: u8,
    /// Boot protocol: 1 keyboard, 2 mouse; 0 a report-protocol interface.
    pub protocol: u8,
    /// Report descriptor length from the HID class descriptor (0: none).
    pub report_len: u16,
    /// Endpoint address (0x8N).
    pub endpoint: u8,
    /// wMaxPacketSize (bits 10:0).
    pub max_packet: u16,
    /// bInterval.
    pub interval: u8,
    /// SuperSpeed companion bMaxBurst.
    pub burst: u8,
}

/// What a configuration descriptor offers.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Configuration {
    /// bConfigurationValue.
    pub value: u8,
    /// HID boot keyboards and mice (alternate setting 0, an interrupt-IN
    /// endpoint each), at most [`MAX_BOOT_INTERFACES`].
    pub boot: alloc::vec::Vec<BootInterface>,
    /// Other HID interfaces (report protocol: subclass 0, or a boot
    /// subclass that is neither keyboard nor mouse) with an interrupt-IN
    /// endpoint and a report descriptor, at most [`MAX_REPORT_INTERFACES`].
    pub report: alloc::vec::Vec<BootInterface>,
    /// Class of the first interface (for the log).
    pub first_class: u8,
    /// Interfaces described.
    pub interfaces: u8,
}

/// Boot interfaces used per device (combo receivers have two or three).
pub const MAX_BOOT_INTERFACES: usize = 4;
/// Report-protocol interfaces read per device (consumer keys).
pub const MAX_REPORT_INTERFACES: usize = 2;

impl Configuration {
    /// Walk a full configuration descriptor. Malformed lengths end the
    /// walk (what was found before stays); a bad header is refused.
    pub fn parse(b: &[u8]) -> Option<Self> {
        if b.len() < 9 || b[0] < 9 || b[1] != usb::CONFIGURATION {
            return None;
        }
        let total = usize::from(u16::from_le_bytes([b[2], b[3]])).min(b.len());
        let mut c = Configuration { value: b[5], first_class: 0, ..Default::default() };
        let mut at = usize::from(b[0]);
        // The current interface: (number, alternate, class, subclass, protocol).
        let mut iface: Option<(u8, u8, u8, u8, u8)> = None;
        let mut taken_for_iface = false;
        // Its HID class descriptor's report descriptor length.
        let mut report_len = 0u16;
        while at + 2 <= total {
            let len = usize::from(b[at]);
            if len < 2 || at + len > total {
                break;
            }
            let d = &b[at..at + len];
            match d[1] {
                usb::INTERFACE if len >= 9 => {
                    if c.interfaces == 0 {
                        c.first_class = d[5];
                    }
                    if d[3] == 0 {
                        c.interfaces = c.interfaces.saturating_add(1);
                    }
                    iface = Some((d[2], d[3], d[5], d[6], d[7]));
                    taken_for_iface = false;
                    report_len = 0;
                }
                usb::HID if len >= 6 => {
                    // bNumDescriptors entries of (type, length) from byte 6.
                    let entries = usize::from(d[5]);
                    for e in d[6..].as_chunks::<3>().0.iter().take(entries) {
                        if e[0] == usb::REPORT && report_len == 0 {
                            report_len = u16::from_le_bytes([e[1], e[2]]);
                        }
                    }
                }
                usb::ENDPOINT if len >= 7 => {
                    if let Some((num, alt, class, sub, proto)) = iface
                        && class == usb::CLASS_HID
                        && alt == 0
                        && !taken_for_iface
                        && d[2] & 0x80 != 0
                        && d[3] & 3 == 3
                    {
                        let boot = sub == 1 && (proto == 1 || proto == 2);
                        let max_packet = u16::from_le_bytes([d[4], d[5]]) & 0x7ff;
                        let ep = BootInterface {
                            interface: num,
                            alternate: alt,
                            protocol: if boot { proto } else { 0 },
                            report_len,
                            endpoint: d[2],
                            max_packet,
                            interval: d[6],
                            burst: 0,
                        };
                        if max_packet == 0 {
                        } else if boot && c.boot.len() < MAX_BOOT_INTERFACES {
                            c.boot.push(ep);
                            taken_for_iface = true;
                        } else if !boot && report_len > 0 && c.report.len() < MAX_REPORT_INTERFACES {
                            c.report.push(ep);
                            taken_for_iface = true;
                        }
                    }
                }
                usb::SS_COMPANION if len >= 6 => {
                    let current = iface.map(|i| i.0);
                    let last = match (c.boot.last(), c.report.last()) {
                        (_, Some(r)) if Some(r.interface) == current => c.report.last_mut(),
                        (Some(b), _) if Some(b.interface) == current => c.boot.last_mut(),
                        _ => None,
                    };
                    if let Some(last) = last
                        && taken_for_iface
                    {
                        last.burst = d[2].min(15);
                    }
                }
                _ => {}
            }
            at += len;
        }
        Some(c)
    }
}

/// Decode a string descriptor (UTF-16LE) to printable ASCII, at most
/// `max` characters (non-ASCII as `?`).
pub fn string_ascii(b: &[u8], max: usize) -> Option<alloc::string::String> {
    if b.len() < 2 || b[1] != usb::STRING {
        return None;
    }
    let len = usize::from(b[0]).min(b.len());
    let mut s = alloc::string::String::new();
    for pair in b[2..len].as_chunks::<2>().0 {
        if s.len() >= max {
            break;
        }
        let c = u16::from_le_bytes(*pair);
        s.push(if (0x20..0x7f).contains(&c) { c as u8 as char } else { '?' });
    }
    let t = s.trim();
    (!t.is_empty()).then(|| alloc::string::String::from(t))
}
