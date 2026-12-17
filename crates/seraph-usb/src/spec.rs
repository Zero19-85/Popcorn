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
    /// Stop Endpoint command.
    pub const STOP_ENDPOINT: u8 = 15;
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
    /// Chain: the next TRB belongs to the same TD.
    pub const CHAIN: u32 = 1 << 4;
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
    /// No slots available (Enable Slot).
    pub const NO_SLOTS: u8 = 9;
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
    /// Bulk OUT.
    pub const BULK_OUT: u32 = 2;
    /// Bulk IN.
    pub const BULK_IN: u32 = 6;
    /// Control (bidirectional).
    pub const CONTROL: u32 = 4;
}

/// Device contexts: slot context, endpoint contexts, input control
/// context. `size` is the context size (32 or 64 bytes, HCCPARAMS1.CSZ).
pub mod ctx {
    /// A slot context: where the device is (root port, route string),
    /// its speed, its transaction translator (a low- or full-speed device
    /// behind a high-speed hub) and, for a hub, its hub fields.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct Slot {
        /// Route string (4 bits per hub tier, tier 1 lowest).
        pub route: u32,
        /// Speed ID.
        pub speed: u8,
        /// The device is low/full speed behind a Multi-TT hub, or is a hub
        /// running Multi-TT.
        pub mtt: bool,
        /// The device is a hub.
        pub hub: bool,
        /// Context entries (the last valid DCI).
        pub entries: u8,
        /// Root hub port number (1-based).
        pub root_port: u8,
        /// A hub's downstream ports.
        pub ports: u8,
        /// TT hub slot ID (0: none).
        pub tt_slot: u8,
        /// TT port number on that hub.
        pub tt_port: u8,
        /// A high-speed hub's TT think time (0..=3).
        pub ttt: u8,
    }

    impl Slot {
        /// The four dwords of the slot context (interrupter target 0).
        pub const fn dwords(&self) -> [u32; 4] {
            [
                (self.route & 0xf_ffff)
                    | ((self.speed as u32 & 0xf) << 20)
                    | ((self.mtt as u32) << 25)
                    | ((self.hub as u32) << 26)
                    | ((self.entries as u32 & 0x1f) << 27),
                ((self.root_port as u32) << 16) | ((self.ports as u32) << 24),
                (self.tt_slot as u32) | ((self.tt_port as u32) << 8) | ((self.ttt as u32 & 3) << 16),
                0,
            ]
        }

        /// Decode the fields back (host tests, the simulator).
        pub const fn from_dwords(d: [u32; 4]) -> Self {
            Self {
                route: d[0] & 0xf_ffff,
                speed: ((d[0] >> 20) & 0xf) as u8,
                mtt: d[0] & (1 << 25) != 0,
                hub: d[0] & (1 << 26) != 0,
                entries: (d[0] >> 27) as u8,
                root_port: (d[1] >> 16) as u8,
                ports: (d[1] >> 24) as u8,
                tt_slot: d[2] as u8,
                tt_port: (d[2] >> 8) as u8,
                ttt: ((d[2] >> 16) & 3) as u8,
            }
        }
    }

    /// Endpoint context dwords.
    ///
    /// `interval` is already in xHCI units (125 us * 2^interval).
    pub fn endpoint(kind: u32, max_packet: u16, burst: u8, interval: u8, dequeue: u64, avg_trb: u16) -> [u32; 8] {
        let esit = u32::from(max_packet) * (u32::from(burst) + 1);
        // Isochronous and interrupt endpoints (odd types) are periodic.
        let periodic = kind & 1 == 1;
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
    /// GET_STATUS.
    pub const GET_STATUS: u8 = 0;
    /// CLEAR_FEATURE.
    pub const CLEAR_FEATURE: u8 = 1;
    /// SET_FEATURE.
    pub const SET_FEATURE: u8 = 3;
    /// SET_INTERFACE.
    pub const SET_INTERFACE: u8 = 11;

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
    /// Hub descriptor type (USB 2.0 hubs; class request).
    pub const HUB: u8 = 0x29;

    /// Hub class.
    pub const CLASS_HUB: u8 = 9;
    /// HID class.
    pub const CLASS_HID: u8 = 3;
    /// Mass storage class.
    pub const CLASS_STORAGE: u8 = 8;
    /// Feature selector ENDPOINT_HALT (CLEAR_FEATURE to an endpoint).
    pub const ENDPOINT_HALT: u16 = 0;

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
    /// bDeviceSubClass.
    pub subclass: u8,
    /// bDeviceProtocol (hubs: 0 full speed, 1 single TT, 2 multi TT, 3
    /// SuperSpeed).
    pub protocol: u8,
    /// bMaxPacketSize0 (an exponent for SuperSpeed).
    pub max_packet0: u8,
    /// Vendor ID.
    pub vendor: u16,
    /// Product ID.
    pub product: u16,
    /// bcdDevice (the device's release number).
    pub release: u16,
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
            subclass: b[5],
            protocol: b[6],
            max_packet0: b[7],
            vendor: u16::from_le_bytes([b[8], b[9]]),
            product: u16::from_le_bytes([b[10], b[11]]),
            release: u16::from_le_bytes([b[12], b[13]]),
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

/// An interface as its descriptor names it (alternate setting 0), for the
/// listing (`/sys/bus/usb/devices/<device>:<config>.<interface>`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct InterfaceDescriptor {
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

/// Interfaces a configuration lists at most (alternate setting 0; a
/// descriptor naming more keeps the first ones).
pub const MAX_LISTED_INTERFACES: usize = 32;

/// What a configuration descriptor offers.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Configuration {
    /// bConfigurationValue.
    pub value: u8,
    /// bmAttributes (bit 6 self-powered, bit 5 remote wake-up).
    pub attributes: u8,
    /// bMaxPower in units of 2 mA (8 mA at SuperSpeed).
    pub max_power: u8,
    /// Every interface (alternate setting 0) in descriptor order, at most
    /// [`MAX_LISTED_INTERFACES`], duplicate numbers left out.
    pub listed: alloc::vec::Vec<InterfaceDescriptor>,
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
    /// A hub's interface: its status-change endpoint (alternate setting
    /// 0) and the alternate setting that selects Multi-TT, if it has one.
    pub hub: Option<HubInterface>,
    /// The first Bulk-Only SCSI mass-storage interface (alternate setting
    /// 0) with a bulk-IN and a bulk-OUT endpoint.
    pub storage: Option<StorageInterface>,
}

/// A bulk endpoint.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BulkEndpoint {
    /// Endpoint address (0x8N IN, 0x0N OUT).
    pub address: u8,
    /// wMaxPacketSize (bits 10:0).
    pub max_packet: u16,
    /// SuperSpeed companion bMaxBurst.
    pub burst: u8,
}

/// A mass-storage interface: class 8, SCSI transparent (6), Bulk-Only
/// Transport (0x50).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StorageInterface {
    /// Interface number.
    pub interface: u8,
    /// Bulk IN.
    pub bulk_in: BulkEndpoint,
    /// Bulk OUT.
    pub bulk_out: BulkEndpoint,
}

/// A hub's interface (class 9).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HubInterface {
    /// Interface number.
    pub interface: u8,
    /// The status-change interrupt-IN endpoint (0x8N; 0 if none found).
    pub endpoint: u8,
    /// Its wMaxPacketSize.
    pub max_packet: u16,
    /// Its bInterval.
    pub interval: u8,
    /// The alternate setting with interface protocol 2 (Multi-TT).
    pub mtt_alternate: Option<u8>,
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
        let mut c =
            Configuration { value: b[5], attributes: b[7], max_power: b[8], first_class: 0, ..Default::default() };
        let mut at = usize::from(b[0]);
        // The current interface: (number, alternate, class, subclass, protocol).
        let mut iface: Option<(u8, u8, u8, u8, u8)> = None;
        let mut taken_for_iface = false;
        // Its HID class descriptor's report descriptor length.
        let mut report_len = 0u16;
        // A Bulk-Only storage interface being read, and which of its bulk
        // endpoints came last (true: IN) for a SuperSpeed companion.
        let mut storage: Option<StorageInterface> = None;
        let mut last_bulk: Option<bool> = None;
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
                        if c.listed.len() < MAX_LISTED_INTERFACES && c.listed.iter().all(|i| i.number != d[2]) {
                            c.listed.push(InterfaceDescriptor {
                                number: d[2],
                                endpoints: d[4],
                                class: d[5],
                                subclass: d[6],
                                protocol: d[7],
                            });
                        }
                    }
                    iface = Some((d[2], d[3], d[5], d[6], d[7]));
                    taken_for_iface = false;
                    report_len = 0;
                    last_bulk = None;
                    if c.storage.is_none() && storage.is_none_or(|s| s.interface != d[2]) {
                        storage = None;
                    }
                    if c.storage.is_none()
                        && storage.is_none()
                        && d[3] == 0
                        && (d[5], d[6], d[7])
                            == (crate::msc::CLASS, crate::msc::SUBCLASS_SCSI, crate::msc::PROTOCOL_BOT)
                    {
                        storage = Some(StorageInterface { interface: d[2], ..Default::default() });
                    }
                    if d[5] == usb::CLASS_HUB {
                        let h = c.hub.get_or_insert(HubInterface { interface: d[2], ..Default::default() });
                        if h.interface == d[2] && d[3] != 0 && d[7] == 2 && h.mtt_alternate.is_none() {
                            h.mtt_alternate = Some(d[3]);
                        }
                    }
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
                    if let Some(s) = storage.as_mut()
                        && iface.is_some_and(|i| i.0 == s.interface && i.1 == 0)
                        && d[3] & 3 == 2
                    {
                        let max_packet = u16::from_le_bytes([d[4], d[5]]) & 0x7ff;
                        let inbound = d[2] & 0x80 != 0;
                        let slot = if inbound { &mut s.bulk_in } else { &mut s.bulk_out };
                        if slot.address == 0 && max_packet != 0 {
                            *slot = BulkEndpoint { address: d[2], max_packet, burst: 0 };
                            last_bulk = Some(inbound);
                        } else {
                            last_bulk = None;
                        }
                        if s.bulk_in.address != 0 && s.bulk_out.address != 0 {
                            c.storage = Some(*s);
                        }
                    }
                    if let Some((num, 0, usb::CLASS_HUB, _, _)) = iface
                        && let Some(h) = c.hub.as_mut()
                        && h.interface == num
                        && h.endpoint == 0
                        && d[2] & 0x80 != 0
                        && d[3] & 3 == 3
                    {
                        h.endpoint = d[2];
                        h.max_packet = u16::from_le_bytes([d[4], d[5]]) & 0x7ff;
                        h.interval = d[6];
                    }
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
                    if let (Some(s), Some(inbound)) = (storage.as_mut(), last_bulk) {
                        let burst = d[2].min(15);
                        if inbound {
                            s.bulk_in.burst = burst
                        } else {
                            s.bulk_out.burst = burst
                        }
                        if c.storage.is_some_and(|c| c.interface == s.interface) {
                            c.storage = Some(*s);
                        }
                    }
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

/// USB 2.0 hub class (chapter 11): descriptor, features, port status.
pub mod hub {
    /// Hub ports a route string can name (4 bits per tier).
    pub const MAX_ROUTED_PORTS: u8 = 15;
    /// Hub tiers below the root a route string can describe.
    pub const MAX_DEPTH: u8 = 5;

    /// Port feature selectors (SET_FEATURE / CLEAR_FEATURE to a port).
    pub mod feature {
        /// PORT_ENABLE (clear only).
        pub const PORT_ENABLE: u16 = 1;
        /// PORT_RESET.
        pub const PORT_RESET: u16 = 4;
        /// PORT_POWER.
        pub const PORT_POWER: u16 = 8;
        /// C_PORT_CONNECTION.
        pub const C_PORT_CONNECTION: u16 = 16;
        /// C_PORT_ENABLE.
        pub const C_PORT_ENABLE: u16 = 17;
        /// C_PORT_SUSPEND.
        pub const C_PORT_SUSPEND: u16 = 18;
        /// C_PORT_OVER_CURRENT.
        pub const C_PORT_OVER_CURRENT: u16 = 19;
        /// C_PORT_RESET.
        pub const C_PORT_RESET: u16 = 20;
        /// C_HUB_LOCAL_POWER (to the hub).
        pub const C_HUB_LOCAL_POWER: u16 = 0;
        /// C_HUB_OVER_CURRENT (to the hub).
        pub const C_HUB_OVER_CURRENT: u16 = 1;
    }

    /// wPortStatus bits.
    pub mod status {
        /// A device is connected.
        pub const CONNECTION: u16 = 1 << 0;
        /// The port is enabled.
        pub const ENABLE: u16 = 1 << 1;
        /// Over-current.
        pub const OVER_CURRENT: u16 = 1 << 3;
        /// Reset in progress.
        pub const RESET: u16 = 1 << 4;
        /// Powered.
        pub const POWER: u16 = 1 << 8;
        /// A low-speed device.
        pub const LOW_SPEED: u16 = 1 << 9;
        /// A high-speed device.
        pub const HIGH_SPEED: u16 = 1 << 10;
    }

    /// wPortChange bits, each with the feature that clears it.
    pub const CHANGES: [(u16, u16); 5] = [
        (1 << 0, feature::C_PORT_CONNECTION),
        (1 << 1, feature::C_PORT_ENABLE),
        (1 << 2, feature::C_PORT_SUSPEND),
        (1 << 3, feature::C_PORT_OVER_CURRENT),
        (1 << 4, feature::C_PORT_RESET),
    ];
    /// wPortChange: connection changed.
    pub const C_CONNECTION: u16 = 1 << 0;
    /// wPortChange: over-current changed.
    pub const C_OVER_CURRENT: u16 = 1 << 3;
    /// wPortChange: reset completed.
    pub const C_RESET: u16 = 1 << 4;

    /// The xHCI speed ID of a device on a hub port (`wPortStatus`).
    pub const fn speed(status: u16) -> u8 {
        if status & status::LOW_SPEED != 0 {
            super::speed::LOW
        } else if status & status::HIGH_SPEED != 0 {
            super::speed::HIGH
        } else {
            super::speed::FULL
        }
    }

    /// The fields of a hub descriptor the driver uses.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct Descriptor {
        /// bNbrPorts.
        pub ports: u8,
        /// wHubCharacteristics.
        pub characteristics: u16,
        /// bPwrOn2PwrGood (2 ms units).
        pub power_on_2ms: u8,
    }

    impl Descriptor {
        /// Parse a USB 2.0 hub descriptor (at least 7 bytes, type 0x29).
        pub fn parse(b: &[u8]) -> Option<Self> {
            if b.len() < 7 || usize::from(b[0]) < 7 || b[1] != super::usb::HUB {
                return None;
            }
            Some(Self { ports: b[2], characteristics: u16::from_le_bytes([b[3], b[4]]), power_on_2ms: b[5] })
        }

        /// TT think time (wHubCharacteristics bits 6:5).
        pub const fn think_time(&self) -> u8 {
            ((self.characteristics >> 5) & 3) as u8
        }

        /// Ports this driver uses: a route string names 1..=15.
        pub fn routed_ports(&self) -> u8 {
            self.ports.min(MAX_ROUTED_PORTS)
        }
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
