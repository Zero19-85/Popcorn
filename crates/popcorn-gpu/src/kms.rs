//! Device-agnostic DRM/KMS core.
//!
//! A [`GpuDevice`] is what a GPU driver provides: displays, buffer memory,
//! 2D resources bound to that memory, scanout, flush, and optionally a
//! [`RenderQueue`] for 3D command submission. Any driver implementing it
//! (VirtIO-GPU today; native Rust drivers, a VirGL render path or a Vulkan
//! WSI back end later) plugs into the same [`Kms`] and so into the same
//! `/dev/dri/*` ABI of the Linux personality.
//!
//! [`Kms`] implements DRM's legacy KMS object model on top: one CRTC, one
//! encoder and one connector per scanout; framebuffers; dumb buffers named
//! by per-client GEM handles; a DRM master. Every call names a **client**
//! (an open `/dev/dri` file), and every client carries the rights of the
//! capability it was opened through (`popcorn-cap`):
//!
//! | right     | allows                                                     |
//! |-----------|------------------------------------------------------------|
//! | `READ`    | open, query (version, caps, resources, connectors, CRTCs)  |
//! | `WRITE`   | dumb buffers, framebuffers, mapping; mode setting + dirty  |
//! |           | flushes when also the DRM master (first writer on card0)   |
//! | `EXECUTE` | 3D contexts and command submission (render nodes)          |
//!
//! Render-node clients get no KMS or dumb-buffer access at all (`Access`),
//! as on Linux. Buffers are reference counted (handles + framebuffers);
//! the device resource and its IOMMU mapping go when the last reference
//! does. Memory already mapped into a process stays valid (the process
//! holds its own handle to the pages) but is no longer device-visible.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::vec::Vec;

use popcorn_cap::Rights;

use crate::{DeviceInfo, Display, Format, GpuError, Memory, PAGE, Rect};

/// A GPU driver, as the KMS core sees it.
pub trait GpuDevice {
    /// Buffer memory (mappable into user space, rw- NX).
    type Memory: Memory;
    /// Static facts.
    fn info(&self) -> DeviceInfo;
    /// Current displays (one per scanout).
    fn displays(&mut self) -> Result<Vec<Display>, GpuError>;
    /// Fresh zeroed memory of at least `bytes`, in chunks.
    fn alloc(&mut self, bytes: u64) -> Result<Vec<Self::Memory>, GpuError>;
    /// A 2D resource of `width x height` pixels backed by `memory` (lines
    /// of `width * 4` bytes); returns its device resource ID.
    fn create(&mut self, width: u32, height: u32, format: Format, memory: &[Self::Memory]) -> Result<u32, GpuError>;
    /// Destroy a resource; its memory is no longer device-visible after.
    fn destroy(&mut self, resource: u32) -> Result<(), GpuError>;
    /// Show `rect` of a resource on `scanout`, or turn the scanout off.
    fn scanout(&mut self, scanout: u32, target: Option<(u32, Rect)>) -> Result<(), GpuError>;
    /// Push `rect` of a resource (lines `pitch` bytes apart) to the displays.
    fn flush(&mut self, resource: u32, rect: Rect, pitch: u32) -> Result<(), GpuError>;
    /// Live resources (leak accounting).
    fn resources(&self) -> usize;
    /// 3D command submission, if the device has it.
    fn render(&mut self) -> Option<&mut dyn RenderQueue> {
        None
    }
    /// Make `memory` device-visible (rw-) as a pinned window that no
    /// resource or scanout uses: popcorn-kv's hot tier on devices without
    /// dedicated VRAM (the stand-in for a ReBAR / SVM window). Returns the
    /// window's device address.
    fn map_window(&mut self, _memory: &Self::Memory) -> Result<u64, GpuError> {
        Err(GpuError::NotSupported)
    }
    /// Undo [`map_window`](Self::map_window); `Ok` once the device can no
    /// longer reach the pages.
    fn unmap_window(&mut self, _window: u64, _pages: usize) -> Result<(), GpuError> {
        Err(GpuError::NotSupported)
    }
    /// Pages mapped as windows now (leak accounting).
    fn window_pages(&self) -> usize {
        0
    }
}

/// 3D command submission (VirGL-style contexts).
pub trait RenderQueue {
    /// A new rendering context.
    fn create_context(&mut self, name: &[u8]) -> Result<u32, GpuError>;
    /// Destroy a context.
    fn destroy_context(&mut self, ctx: u32) -> Result<(), GpuError>;
    /// Submit a command stream to a context.
    fn submit_3d(&mut self, ctx: u32, commands: &[u8]) -> Result<(), GpuError>;
}

/// KMS failures (the Linux personality maps them to errno values).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KmsError {
    /// Bad argument (`EINVAL`).
    Invalid,
    /// No such object (`ENOENT`).
    NoEntry,
    /// The client's rights or node do not allow it (`EACCES`).
    Access,
    /// Needs the DRM master (`EPERM`... Linux uses `EACCES` for most).
    NotMaster,
    /// Out of memory (`ENOMEM`).
    NoMemory,
    /// Object in use (`EBUSY`).
    Busy,
    /// Not supported by this device (`EOPNOTSUPP`).
    NotSupported,
    /// The device failed (`EIO`).
    Device(GpuError),
}

impl From<GpuError> for KmsError {
    fn from(e: GpuError) -> Self {
        match e {
            GpuError::NoMemory => KmsError::NoMemory,
            GpuError::Invalid => KmsError::Invalid,
            e => KmsError::Device(e),
        }
    }
}

/// Which `/dev/dri` node a client opened.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Node {
    /// `card0`: KMS + dumb buffers.
    Primary,
    /// `renderD128`: rendering only.
    Render,
}

/// A client (open file) of the KMS core.
pub type ClientId = u64;

/// First CRTC object ID (CRTC `i` is `CRTC_BASE + i`).
pub const CRTC_BASE: u32 = 0x20;
/// First encoder object ID.
pub const ENCODER_BASE: u32 = 0x40;
/// First connector object ID.
pub const CONNECTOR_BASE: u32 = 0x60;
/// First framebuffer object ID.
pub const FB_BASE: u32 = 0x100;
/// `DRM_MODE_CONNECTOR_VIRTUAL`.
pub const CONNECTOR_VIRTUAL: u32 = 15;
/// `DRM_MODE_ENCODER_VIRTUAL`.
pub const ENCODER_VIRTUAL: u32 = 5;
/// `DRM_MODE_TYPE_PREFERRED`.
pub const MODE_TYPE_PREFERRED: u32 = 1 << 3;
/// `DRM_MODE_TYPE_DRIVER`.
pub const MODE_TYPE_DRIVER: u32 = 1 << 6;
/// Largest dumb buffer (64 MiB).
pub const MAX_DUMB_BYTES: u64 = 64 << 20;
/// Spacing of fake mmap offsets of dumb buffers (`MAP_DUMB`).
pub const MAP_STRIDE: u64 = 1 << 28;

/// `struct drm_mode_modeinfo` in Rust form.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ModeInfo {
    /// Pixel clock in kHz.
    pub clock: u32,
    /// Horizontal timings.
    pub hdisplay: u16,
    /// See `hdisplay`.
    pub hsync_start: u16,
    /// See `hdisplay`.
    pub hsync_end: u16,
    /// See `hdisplay`.
    pub htotal: u16,
    /// See `hdisplay`.
    pub hskew: u16,
    /// Vertical timings.
    pub vdisplay: u16,
    /// See `vdisplay`.
    pub vsync_start: u16,
    /// See `vdisplay`.
    pub vsync_end: u16,
    /// See `vdisplay`.
    pub vtotal: u16,
    /// See `vdisplay`.
    pub vscan: u16,
    /// Refresh rate in Hz.
    pub vrefresh: u32,
    /// `DRM_MODE_FLAG_*`.
    pub flags: u32,
    /// `DRM_MODE_TYPE_*`.
    pub kind: u32,
    /// NUL-padded name (`"1280x800"`).
    pub name: [u8; 32],
}

impl ModeInfo {
    /// A 60 Hz mode with reduced-blanking-style timings.
    pub fn new(w: u16, h: u16, preferred: bool) -> Self {
        let (htotal, vtotal) = (w.saturating_add(160), h.saturating_add(30));
        let mut name = [0u8; 32];
        let mut s = String::new();
        let _ = core::fmt::write(&mut s, format_args!("{w}x{h}"));
        name[..s.len().min(31)].copy_from_slice(&s.as_bytes()[..s.len().min(31)]);
        Self {
            clock: (u32::from(htotal) * u32::from(vtotal) * 60).div_ceil(1000),
            hdisplay: w,
            hsync_start: w.saturating_add(48),
            hsync_end: w.saturating_add(80),
            htotal,
            hskew: 0,
            vdisplay: h,
            vsync_start: h.saturating_add(3),
            vsync_end: h.saturating_add(9),
            vtotal,
            vscan: 0,
            vrefresh: 60,
            flags: 0,
            kind: MODE_TYPE_DRIVER | if preferred { MODE_TYPE_PREFERRED } else { 0 },
            name,
        }
    }
}

/// `MODE_GETRESOURCES`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Resources {
    /// The caller's framebuffers.
    pub fbs: Vec<u32>,
    /// CRTCs.
    pub crtcs: Vec<u32>,
    /// Connectors.
    pub connectors: Vec<u32>,
    /// Encoders.
    pub encoders: Vec<u32>,
    /// Size limits.
    pub min_width: u32,
    /// See `min_width`.
    pub max_width: u32,
    /// See `min_width`.
    pub min_height: u32,
    /// See `min_width`.
    pub max_height: u32,
}

/// `MODE_GETCONNECTOR`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConnectorInfo {
    /// Object ID.
    pub id: u32,
    /// Current encoder (0: none).
    pub encoder: u32,
    /// `DRM_MODE_CONNECTOR_*`.
    pub kind: u32,
    /// Index among connectors of that kind (1-based).
    pub kind_id: u32,
    /// 1 connected, 2 disconnected.
    pub connection: u32,
    /// Physical size in mm.
    pub mm_width: u32,
    /// See `mm_width`.
    pub mm_height: u32,
    /// `DRM_MODE_SUBPIXEL_*` (1 unknown).
    pub subpixel: u32,
    /// Modes, preferred first.
    pub modes: Vec<ModeInfo>,
    /// Possible encoders.
    pub encoders: Vec<u32>,
}

/// `MODE_GETENCODER`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EncoderInfo {
    /// Object ID.
    pub id: u32,
    /// `DRM_MODE_ENCODER_*`.
    pub kind: u32,
    /// Current CRTC (0: none).
    pub crtc: u32,
    /// Bit `i`: CRTC index `i` possible.
    pub possible_crtcs: u32,
    /// Encoders it can clone with.
    pub possible_clones: u32,
}

/// `MODE_GETCRTC`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CrtcInfo {
    /// Object ID.
    pub id: u32,
    /// Framebuffer shown (0: none).
    pub fb: u32,
    /// Position in the framebuffer.
    pub x: u32,
    /// See `x`.
    pub y: u32,
    /// Gamma LUT size.
    pub gamma_size: u32,
    /// Current mode, if enabled.
    pub mode: Option<ModeInfo>,
}

/// `MODE_CREATE_DUMB` result.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DumbInfo {
    /// GEM handle (client-local).
    pub handle: u32,
    /// Bytes per line.
    pub pitch: u32,
    /// Bytes.
    pub size: u64,
}

/// `MODE_GETFB` result.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FbInfo {
    /// Object ID.
    pub id: u32,
    /// Pixels.
    pub width: u32,
    /// Pixels.
    pub height: u32,
    /// Bytes per line.
    pub pitch: u32,
    /// Bits per pixel.
    pub bpp: u32,
    /// Colour depth.
    pub depth: u32,
    /// A handle to the buffer in the caller's namespace (0 if it has none).
    pub handle: u32,
}

/// A framebuffer request (`ADDFB` / `ADDFB2`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FbRequest {
    /// Pixels.
    pub width: u32,
    /// Pixels.
    pub height: u32,
    /// Pixel format.
    pub format: Format,
    /// Bytes per line.
    pub pitch: u32,
    /// Byte offset of the first pixel in the buffer.
    pub offset: u32,
    /// GEM handle of the buffer.
    pub handle: u32,
}

/// Counters for leak accounting and reports.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct KmsStats {
    /// Clients open now.
    pub clients: usize,
    /// Buffers alive (device resources owned by the KMS core).
    pub buffers: usize,
    /// Framebuffers alive.
    pub framebuffers: usize,
    /// CRTCs enabled.
    pub active_crtcs: usize,
    /// Clients ever opened.
    pub opened: u64,
    /// Flushes pushed to the device.
    pub flushes: u64,
    /// Mode sets.
    pub modesets: u64,
    /// Page flips.
    pub flips: u64,
    /// Bytes of buffer memory claimed by clients now (their share of the
    /// device's memory: what a gaming workload takes from the VRAM budget).
    pub buffer_bytes: u64,
}

struct Client {
    node: Node,
    rights: Rights,
    /// Who opened it (the personality's tag: its process's agent id).
    owner: u64,
    handles: BTreeMap<u32, u64>,
    next_handle: u32,
    contexts: BTreeSet<u32>,
}

struct Buffer<M> {
    width: u32,
    height: u32,
    pitch: u32,
    size: u64,
    resource: u32,
    memory: Vec<M>,
    refs: u32,
}

struct Fb {
    owner: ClientId,
    buffer: u64,
    width: u32,
    height: u32,
    pitch: u32,
    format: Format,
}

#[derive(Clone, Copy, Default)]
struct Crtc {
    fb: Option<u32>,
    x: u32,
    y: u32,
    mode: Option<ModeInfo>,
}

/// The KMS core over one device.
pub struct Kms<G: GpuDevice> {
    dev: G,
    info: DeviceInfo,
    displays: Vec<Display>,
    clients: BTreeMap<ClientId, Client>,
    next_client: ClientId,
    master: Option<ClientId>,
    buffers: BTreeMap<u64, Buffer<G::Memory>>,
    next_buffer: u64,
    fbs: BTreeMap<u32, Fb>,
    next_fb: u32,
    crtcs: Vec<Crtc>,
    stats: KmsStats,
}

impl<G: GpuDevice> core::fmt::Debug for Kms<G> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Kms({} {:?})", self.info.driver, self.stats())
    }
}

/// Standard modes offered below the preferred one.
const STANDARD_MODES: [(u16, u16); 7] =
    [(1920, 1080), (1600, 900), (1280, 1024), (1280, 720), (1024, 768), (800, 600), (640, 480)];

impl<G: GpuDevice> Kms<G> {
    /// Take over `dev` (reads its displays once).
    pub fn new(dev: G) -> Result<Self, GpuError> {
        Self::try_new(dev).map_err(|(e, _)| e)
    }

    /// [`new`](Self::new), handing the device back on failure (so a caller
    /// can shut it down in order).
    pub fn try_new(mut dev: G) -> Result<Self, (GpuError, G)> {
        let info = dev.info();
        let displays = match dev.displays() {
            Ok(d) => d,
            Err(e) => return Err((e, dev)),
        };
        let crtcs = alloc::vec![Crtc::default(); displays.len()];
        Ok(Self {
            dev,
            info,
            displays,
            clients: BTreeMap::new(),
            next_client: 1,
            master: None,
            buffers: BTreeMap::new(),
            next_buffer: 1,
            fbs: BTreeMap::new(),
            next_fb: FB_BASE,
            crtcs,
            stats: KmsStats::default(),
        })
    }

    /// The device.
    pub fn device(&self) -> &G {
        &self.dev
    }

    /// The device, mutably (self-tests).
    pub fn device_mut(&mut self) -> &mut G {
        &mut self.dev
    }

    /// Device facts.
    pub fn info(&self) -> &DeviceInfo {
        &self.info
    }

    /// Every connector as user space names it (`Virtual-N`, the connector
    /// type `MODE_GETCONNECTOR` reports), whether a display is connected and
    /// its modes as `WxH`, preferred first (Linux's sysfs `status` / `modes`).
    pub fn outputs(&self) -> Vec<(String, bool, Vec<String>)> {
        (0..self.displays.len())
            .map(|i| {
                let mut name = String::new();
                let _ = core::fmt::write(&mut name, format_args!("Virtual-{}", i + 1));
                let modes = self
                    .modes(i)
                    .iter()
                    .map(|m| {
                        let mut s = String::new();
                        let _ = core::fmt::write(&mut s, format_args!("{}x{}", m.hdisplay, m.vdisplay));
                        s
                    })
                    .collect();
                (name, self.displays[i].enabled, modes)
            })
            .collect()
    }

    /// Counters.
    pub fn stats(&self) -> KmsStats {
        KmsStats {
            clients: self.clients.len(),
            buffers: self.buffers.len(),
            framebuffers: self.fbs.len(),
            active_crtcs: self.crtcs.iter().filter(|c| c.mode.is_some()).count(),
            buffer_bytes: self.buffers.values().map(|b| b.size).sum(),
            ..self.stats
        }
    }

    /// Give the device back (every client must be closed).
    pub fn into_device(self) -> G {
        self.dev
    }

    // ---- clients -------------------------------------------------------

    /// Open a client on `node` with the rights of the capability it was
    /// opened through (needs `READ`). The first primary client with `WRITE`
    /// becomes the DRM master.
    pub fn open(&mut self, node: Node, rights: Rights) -> Result<ClientId, KmsError> {
        self.open_for(node, rights, 0)
    }

    /// [`open`](Self::open) on behalf of `owner` (an opaque tag the caller
    /// chooses, reported by [`master_owner`](Self::master_owner)).
    pub fn open_for(&mut self, node: Node, rights: Rights, owner: u64) -> Result<ClientId, KmsError> {
        if !rights.contains(Rights::READ) {
            return Err(KmsError::Access);
        }
        let id = self.next_client;
        self.next_client += 1;
        self.clients.insert(
            id,
            Client { node, rights, owner, handles: BTreeMap::new(), next_handle: 1, contexts: BTreeSet::new() },
        );
        if node == Node::Primary && rights.contains(Rights::WRITE) && self.master.is_none() {
            self.master = Some(id);
        }
        self.stats.opened += 1;
        Ok(id)
    }

    /// Close a client: its framebuffers go (CRTCs showing them are turned
    /// off), its handles are dropped (buffers without references are
    /// destroyed), its 3D contexts destroyed, mastership released.
    pub fn close(&mut self, client: ClientId) {
        let Some(c) = self.clients.remove(&client) else { return };
        let fbs: Vec<u32> = self.fbs.iter().filter(|(_, f)| f.owner == client).map(|(&id, _)| id).collect();
        for fb in fbs {
            self.remove_fb(fb);
        }
        for (_, buf) in c.handles {
            self.unref(buf);
        }
        if let Some(r) = self.dev.render() {
            for ctx in c.contexts {
                let _ = r.destroy_context(ctx);
            }
        }
        if self.master == Some(client) {
            self.master = None;
        }
    }

    /// `SET_MASTER` (`on`) / `DROP_MASTER`: take mastership if nobody holds
    /// it (`Busy` otherwise), or give it up.
    pub fn set_master(&mut self, client: ClientId, on: bool) -> Result<(), KmsError> {
        self.kms(client, Rights::WRITE)?;
        match (on, self.master) {
            (true, None) => self.master = Some(client),
            (true, Some(m)) if m == client => {}
            (true, Some(_)) => return Err(KmsError::Busy),
            (false, Some(m)) if m == client => self.master = None,
            (false, _) => return Err(KmsError::Invalid),
        }
        Ok(())
    }

    /// Whether `client` is the DRM master.
    pub fn is_master(&self, client: ClientId) -> bool {
        self.master == Some(client)
    }

    /// The owner tag of the DRM master's client, if there is a master.
    pub fn master_owner(&self) -> Option<u64> {
        self.master.and_then(|m| self.clients.get(&m)).map(|c| c.owner)
    }

    fn client(&self, id: ClientId) -> Result<&Client, KmsError> {
        self.clients.get(&id).ok_or(KmsError::Invalid)
    }

    /// The client may use KMS with `needed` rights (primary node only).
    fn kms(&self, id: ClientId, needed: Rights) -> Result<&Client, KmsError> {
        let c = self.client(id)?;
        if c.node != Node::Primary || !c.rights.contains(needed) {
            return Err(KmsError::Access);
        }
        Ok(c)
    }

    fn master_only(&self, id: ClientId) -> Result<(), KmsError> {
        self.kms(id, Rights::WRITE)?;
        if self.master != Some(id) {
            return Err(KmsError::NotMaster);
        }
        Ok(())
    }

    // ---- queries -------------------------------------------------------

    /// `GET_CAP`.
    pub fn get_cap(&self, client: ClientId, cap: u64) -> Result<u64, KmsError> {
        let c = self.client(client)?;
        let primary = c.node == Node::Primary;
        Ok(match cap {
            0x1 => u64::from(primary), // DUMB_BUFFER
            0x2 => 0,                  // VBLANK_HIGH_CRTC
            0x3 => 24,                 // DUMB_PREFERRED_DEPTH
            0x4 => 0,                  // DUMB_PREFER_SHADOW
            0x5 => 0,                  // PRIME
            0x6 => 1,                  // TIMESTAMP_MONOTONIC
            0x7 => 0,                  // ASYNC_PAGE_FLIP
            0x8 | 0x9 => 64,           // CURSOR_WIDTH / HEIGHT
            0x10 => 0,                 // ADDFB2_MODIFIERS
            0x11 => 0,                 // PAGE_FLIP_TARGET
            0x12 => 1,                 // CRTC_IN_VBLANK_EVENT
            0x13 | 0x14 => 0,          // SYNCOBJ, SYNCOBJ_TIMELINE
            _ => return Err(KmsError::Invalid),
        })
    }

    /// `SET_CLIENT_CAP`: stereo and universal planes are accepted (and
    /// change nothing here); atomic mode setting is not supported.
    pub fn set_client_cap(&mut self, client: ClientId, cap: u64, value: u64) -> Result<(), KmsError> {
        self.client(client)?;
        match cap {
            1 | 2 if value <= 1 => Ok(()),    // STEREO_3D, UNIVERSAL_PLANES
            3 => Err(KmsError::NotSupported), // ATOMIC
            _ => Err(KmsError::Invalid),
        }
    }

    /// `MODE_GETRESOURCES` (framebuffers: the caller's own, as on Linux).
    pub fn resources(&self, client: ClientId) -> Result<Resources, KmsError> {
        self.kms(client, Rights::READ)?;
        let n = self.displays.len() as u32;
        Ok(Resources {
            fbs: self.fbs.iter().filter(|(_, f)| f.owner == client).map(|(&id, _)| id).collect(),
            crtcs: (0..n).map(|i| CRTC_BASE + i).collect(),
            connectors: (0..n).map(|i| CONNECTOR_BASE + i).collect(),
            encoders: (0..n).map(|i| ENCODER_BASE + i).collect(),
            min_width: 32,
            max_width: self.info.max_dimension,
            min_height: 32,
            max_height: self.info.max_dimension,
        })
    }

    fn index(&self, id: u32, base: u32) -> Result<usize, KmsError> {
        let i = id.checked_sub(base).ok_or(KmsError::NoEntry)? as usize;
        if i < self.displays.len() { Ok(i) } else { Err(KmsError::NoEntry) }
    }

    /// Modes of display `i`: preferred first, then standard modes that fit.
    fn modes(&self, i: usize) -> Vec<ModeInfo> {
        let d = &self.displays[i];
        if !d.enabled || d.width == 0 || d.height == 0 {
            return Vec::new();
        }
        let (w, h) = (d.width.min(u32::from(u16::MAX)) as u16, d.height.min(u32::from(u16::MAX)) as u16);
        let mut modes = alloc::vec![ModeInfo::new(w, h, true)];
        if self.info.fixed_mode {
            return modes;
        }
        for (mw, mh) in STANDARD_MODES {
            if mw <= w && mh <= h && (mw, mh) != (w, h) {
                modes.push(ModeInfo::new(mw, mh, false));
            }
        }
        modes
    }

    /// `MODE_GETCONNECTOR`.
    pub fn connector(&self, client: ClientId, id: u32) -> Result<ConnectorInfo, KmsError> {
        self.kms(client, Rights::READ)?;
        let i = self.index(id, CONNECTOR_BASE)?;
        let d = &self.displays[i];
        Ok(ConnectorInfo {
            id,
            encoder: ENCODER_BASE + i as u32,
            kind: CONNECTOR_VIRTUAL,
            kind_id: i as u32 + 1,
            connection: if d.enabled { 1 } else { 2 },
            // ~96 dpi.
            mm_width: d.width * 254 / 960,
            mm_height: d.height * 254 / 960,
            subpixel: 1,
            modes: self.modes(i),
            encoders: alloc::vec![ENCODER_BASE + i as u32],
        })
    }

    /// `MODE_GETENCODER`.
    pub fn encoder(&self, client: ClientId, id: u32) -> Result<EncoderInfo, KmsError> {
        self.kms(client, Rights::READ)?;
        let i = self.index(id, ENCODER_BASE)?;
        Ok(EncoderInfo {
            id,
            kind: ENCODER_VIRTUAL,
            crtc: if self.crtcs[i].mode.is_some() { CRTC_BASE + i as u32 } else { 0 },
            possible_crtcs: 1 << i,
            possible_clones: 0,
        })
    }

    /// `MODE_GETCRTC`.
    pub fn crtc(&self, client: ClientId, id: u32) -> Result<CrtcInfo, KmsError> {
        self.kms(client, Rights::READ)?;
        let i = self.index(id, CRTC_BASE)?;
        let c = self.crtcs[i];
        Ok(CrtcInfo { id, fb: c.fb.unwrap_or(0), x: c.x, y: c.y, gamma_size: 0, mode: c.mode })
    }

    // ---- buffers -------------------------------------------------------

    /// `MODE_CREATE_DUMB`: a `width x height` buffer of `bpp` bits per pixel
    /// (32 only), lines `width * 4` bytes apart, backed by a device resource.
    pub fn create_dumb(&mut self, client: ClientId, width: u32, height: u32, bpp: u32) -> Result<DumbInfo, KmsError> {
        self.kms(client, Rights::WRITE)?;
        let max = self.info.max_dimension;
        if bpp != 32 || width == 0 || height == 0 || width > max || height > max {
            return Err(KmsError::Invalid);
        }
        let pitch = width * 4;
        let size = (u64::from(pitch) * u64::from(height)).next_multiple_of(PAGE);
        if size > MAX_DUMB_BYTES {
            return Err(KmsError::Invalid);
        }
        let memory = self.dev.alloc(size)?;
        let resource = self.dev.create(width, height, Format::Xrgb8888, &memory)?;
        let id = self.next_buffer;
        self.next_buffer += 1;
        self.buffers.insert(id, Buffer { width, height, pitch, size, resource, memory, refs: 1 });
        let c = self.clients.get_mut(&client).ok_or(KmsError::Invalid)?;
        let handle = c.next_handle;
        c.next_handle += 1;
        c.handles.insert(handle, id);
        Ok(DumbInfo { handle, pitch, size })
    }

    fn buffer_of(&self, client: ClientId, handle: u32) -> Result<u64, KmsError> {
        self.client(client)?.handles.get(&handle).copied().ok_or(KmsError::NoEntry)
    }

    /// `MODE_MAP_DUMB`: the fake offset to `mmap` the buffer at.
    pub fn map_dumb(&self, client: ClientId, handle: u32) -> Result<u64, KmsError> {
        self.kms(client, Rights::WRITE)?;
        let b = self.buffer_of(client, handle)?;
        Ok(b * MAP_STRIDE)
    }

    /// The memory behind a `mmap(offset, len)` of a dumb buffer the client
    /// holds a handle to. Returns the chunks covering `[0, len)` (the
    /// mapping always starts at the buffer's first byte).
    pub fn mmap(&self, client: ClientId, offset: u64, len: u64) -> Result<Vec<G::Memory>, KmsError> {
        let c = self.kms(client, Rights::WRITE)?;
        if !offset.is_multiple_of(MAP_STRIDE) {
            return Err(KmsError::Invalid);
        }
        let id = offset / MAP_STRIDE;
        if !c.handles.values().any(|&b| b == id) {
            return Err(KmsError::Access);
        }
        let b = self.buffers.get(&id).ok_or(KmsError::NoEntry)?;
        if len == 0 || len > b.size {
            return Err(KmsError::Invalid);
        }
        let mut out = Vec::new();
        let mut covered = 0u64;
        for m in &b.memory {
            if covered >= len {
                break;
            }
            out.push(m.clone());
            covered += m.pages() as u64 * PAGE;
        }
        Ok(out)
    }

    /// `MODE_DESTROY_DUMB` / `GEM_CLOSE`: drop a handle.
    pub fn close_handle(&mut self, client: ClientId, handle: u32) -> Result<(), KmsError> {
        let c = self.clients.get_mut(&client).ok_or(KmsError::Invalid)?;
        let id = c.handles.remove(&handle).ok_or(KmsError::NoEntry)?;
        self.unref(id);
        Ok(())
    }

    fn unref(&mut self, id: u64) {
        let Some(b) = self.buffers.get_mut(&id) else { return };
        b.refs -= 1;
        if b.refs == 0
            && let Some(b) = self.buffers.remove(&id)
        {
            // A failure leaves the resource on the device; its memory stays
            // mapped for it (the DMA layer never reuses a page it could not unmap).
            let _ = self.dev.destroy(b.resource);
        }
    }

    // ---- framebuffers --------------------------------------------------

    /// `MODE_ADDFB` / `MODE_ADDFB2`.
    pub fn add_fb(&mut self, client: ClientId, req: FbRequest) -> Result<u32, KmsError> {
        self.kms(client, Rights::WRITE)?;
        let id = self.buffer_of(client, req.handle)?;
        let b = self.buffers.get_mut(&id).ok_or(KmsError::NoEntry)?;
        // The device's resource has the buffer's geometry: the framebuffer
        // must use its pitch, start at its first byte and fit inside it.
        let ok = req.width > 0
            && req.height > 0
            && req.width <= b.width
            && req.height <= b.height
            && req.pitch == b.pitch
            && req.offset == 0
            && req.width.checked_mul(req.format.bytes_per_pixel()).is_some_and(|l| l <= req.pitch);
        if !ok {
            return Err(KmsError::Invalid);
        }
        b.refs += 1;
        let fb = self.next_fb;
        self.next_fb += 1;
        self.fbs.insert(
            fb,
            Fb {
                owner: client,
                buffer: id,
                width: req.width,
                height: req.height,
                pitch: req.pitch,
                format: req.format,
            },
        );
        Ok(fb)
    }

    /// `MODE_GETFB`.
    pub fn get_fb(&self, client: ClientId, fb: u32) -> Result<FbInfo, KmsError> {
        let c = self.kms(client, Rights::READ)?;
        let f = self.fbs.get(&fb).ok_or(KmsError::NoEntry)?;
        let handle = c.handles.iter().find(|(_, b)| **b == f.buffer).map_or(0, |(&h, _)| h);
        let depth = match f.format {
            Format::Xrgb8888 => 24,
            Format::Argb8888 => 32,
        };
        Ok(FbInfo { id: fb, width: f.width, height: f.height, pitch: f.pitch, bpp: 32, depth, handle })
    }

    /// `MODE_RMFB`: only its owner may remove it; CRTCs showing it go off.
    pub fn rm_fb(&mut self, client: ClientId, fb: u32) -> Result<(), KmsError> {
        self.kms(client, Rights::WRITE)?;
        let f = self.fbs.get(&fb).ok_or(KmsError::NoEntry)?;
        if f.owner != client {
            return Err(KmsError::NoEntry);
        }
        self.remove_fb(fb);
        Ok(())
    }

    fn remove_fb(&mut self, fb: u32) {
        for i in 0..self.crtcs.len() {
            if self.crtcs[i].fb == Some(fb) {
                let _ = self.dev.scanout(i as u32, None);
                self.crtcs[i] = Crtc::default();
            }
        }
        if let Some(f) = self.fbs.remove(&fb) {
            self.unref(f.buffer);
        }
    }

    /// `MODE_DIRTYFB`: push the clipped areas (all of it if `clips` is empty)
    /// to the device. Master only.
    pub fn dirty_fb(&mut self, client: ClientId, fb: u32, clips: &[Rect]) -> Result<(), KmsError> {
        self.master_only(client)?;
        let f = self.fbs.get(&fb).ok_or(KmsError::NoEntry)?;
        let b = self.buffers.get(&f.buffer).ok_or(KmsError::NoEntry)?;
        let (resource, pitch, w, h) = (b.resource, f.pitch, f.width, f.height);
        let whole = [Rect::new(0, 0, w, h)];
        let clips = if clips.is_empty() { &whole[..] } else { clips };
        if clips.len() > 256 {
            return Err(KmsError::Invalid);
        }
        for r in clips {
            let r = r.clamp(w, h);
            if !r.is_empty() {
                self.dev.flush(resource, r, pitch)?;
                self.stats.flushes += 1;
            }
        }
        Ok(())
    }

    /// A batch of flushes (one rectangle of one framebuffer each), as a
    /// bypass lane submits them: one master check, then each flush on its
    /// own (one bad entry does not fail the rest). Master only, like
    /// `DIRTYFB`; an empty rectangle flushes nothing.
    pub fn flush_batch(&mut self, client: ClientId, items: &[(u32, Rect)]) -> Vec<Result<(), KmsError>> {
        if let Err(e) = self.master_only(client) {
            return alloc::vec![Err(e); items.len()];
        }
        items
            .iter()
            .map(|&(fb, r)| {
                let f = self.fbs.get(&fb).ok_or(KmsError::NoEntry)?;
                let b = self.buffers.get(&f.buffer).ok_or(KmsError::NoEntry)?;
                let (resource, pitch) = (b.resource, f.pitch);
                let r = r.clamp(f.width, f.height);
                if !r.is_empty() {
                    self.dev.flush(resource, r, pitch)?;
                    self.stats.flushes += 1;
                }
                Ok(())
            })
            .collect()
    }

    /// `MODE_SETCRTC`. `fb`: `Some(id)` to show a framebuffer, `None` to
    /// keep the current one (Linux's `fb_id == -1`); `(x, y)`: the
    /// framebuffer position shown at the top left; a `None` mode turns the
    /// CRTC off (then no connectors may be named). Master only.
    pub fn set_crtc(
        &mut self,
        client: ClientId,
        crtc: u32,
        fb: Option<u32>,
        (x, y): (u32, u32),
        connectors: &[u32],
        mode: Option<ModeInfo>,
    ) -> Result<(), KmsError> {
        self.master_only(client)?;
        let i = self.index(crtc, CRTC_BASE)?;
        let Some(mode) = mode else {
            if !connectors.is_empty() {
                return Err(KmsError::Invalid);
            }
            if self.crtcs[i].mode.is_some() {
                self.dev.scanout(i as u32, None)?;
            }
            self.crtcs[i] = Crtc::default();
            self.stats.modesets += 1;
            return Ok(());
        };
        if connectors.len() != 1 || connectors[0] != CONNECTOR_BASE + i as u32 {
            return Err(KmsError::Invalid);
        }
        let fb = fb.or(self.crtcs[i].fb).ok_or(KmsError::Invalid)?;
        let f = self.fbs.get(&fb).ok_or(KmsError::NoEntry)?;
        let (w, h) = (u32::from(mode.hdisplay), u32::from(mode.vdisplay));
        let max = self.info.max_dimension;
        if w == 0 || h == 0 || w > max || h > max {
            return Err(KmsError::Invalid);
        }
        let rect = Rect::new(x, y, w, h);
        if !rect.fits(f.width, f.height) {
            return Err(KmsError::Invalid);
        }
        let resource = self.buffers.get(&f.buffer).ok_or(KmsError::NoEntry)?.resource;
        self.dev.scanout(i as u32, Some((resource, rect)))?;
        self.crtcs[i] = Crtc { fb: Some(fb), x, y, mode: Some(mode) };
        self.stats.modesets += 1;
        Ok(())
    }

    /// `MODE_PAGE_FLIP`: show framebuffer `fb` on the active CRTC `crtc`
    /// (same size as the one shown, the whole mode pushed to the device at
    /// once). Returns the mode's refresh rate (Hz, at least 1): the caller
    /// times the flip-complete event on the next vblank. Master only.
    pub fn page_flip(&mut self, client: ClientId, crtc: u32, fb: u32) -> Result<u32, KmsError> {
        self.master_only(client)?;
        let i = self.index(crtc, CRTC_BASE)?;
        let c = self.crtcs[i];
        let mode = c.mode.ok_or(KmsError::Invalid)?;
        let f = self.fbs.get(&fb).ok_or(KmsError::NoEntry)?;
        let (w, h) = (u32::from(mode.hdisplay), u32::from(mode.vdisplay));
        let rect = Rect::new(c.x, c.y, w, h);
        if !rect.fits(f.width, f.height) {
            return Err(KmsError::Invalid);
        }
        let (pitch, buffer) = (f.pitch, f.buffer);
        let resource = self.buffers.get(&buffer).ok_or(KmsError::NoEntry)?.resource;
        self.dev.scanout(i as u32, Some((resource, rect)))?;
        self.dev.flush(resource, rect, pitch)?;
        self.crtcs[i].fb = Some(fb);
        self.stats.flips += 1;
        self.stats.flushes += 1;
        Ok(mode.vrefresh.max(1))
    }

    /// Refresh rate (Hz) of CRTC number `pipe` (0-based) for `WAIT_VBLANK`:
    /// `Invalid` if it is off. Any client of the primary node may ask.
    pub fn vblank_hz(&self, client: ClientId, pipe: u32) -> Result<u32, KmsError> {
        self.kms(client, Rights::READ)?;
        let c = self.crtcs.get(pipe as usize).ok_or(KmsError::Invalid)?;
        Ok(c.mode.ok_or(KmsError::Invalid)?.vrefresh.max(1))
    }

    /// The CRTC id of pipe `pipe` (0-based).
    pub fn crtc_id(pipe: u32) -> u32 {
        CRTC_BASE + pipe
    }

    /// Whether any CRTC shows a framebuffer (the kernel console stays off
    /// the screen meanwhile on devices that share it).
    pub fn scanning_out(&self) -> bool {
        self.crtcs.iter().any(|c| c.mode.is_some())
    }

    // ---- rendering -------------------------------------------------------

    /// A 3D context for `client` (needs `EXECUTE` and a render-capable device).
    pub fn create_context(&mut self, client: ClientId, name: &[u8]) -> Result<u32, KmsError> {
        let c = self.client(client)?;
        if !c.rights.contains(Rights::EXECUTE) {
            return Err(KmsError::Access);
        }
        let r = self.dev.render().ok_or(KmsError::NotSupported)?;
        let ctx = r.create_context(name)?;
        if let Some(c) = self.clients.get_mut(&client) {
            c.contexts.insert(ctx);
        }
        Ok(ctx)
    }

    /// Submit 3D commands to one of the client's contexts.
    pub fn submit_3d(&mut self, client: ClientId, ctx: u32, commands: &[u8]) -> Result<(), KmsError> {
        let c = self.client(client)?;
        if !c.rights.contains(Rights::EXECUTE) || !c.contexts.contains(&ctx) {
            return Err(KmsError::Access);
        }
        let r = self.dev.render().ok_or(KmsError::NotSupported)?;
        Ok(r.submit_3d(ctx, commands)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::soft::SoftGpu;

    const RW: Rights = Rights::from_bits(Rights::READ.bits() | Rights::WRITE.bits());

    fn kms() -> Kms<SoftGpu> {
        Kms::new(SoftGpu::new(&[(1280, 800)])).unwrap()
    }

    #[test]
    fn outputs_name_connectors_and_list_their_modes() {
        let k = kms();
        let out = k.outputs();
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].0, "Virtual-1");
        assert!(out[0].1, "connected");
        assert_eq!(out[0].2[0], "1280x800", "preferred first");
        assert!(out[0].2.iter().any(|m| m == "1024x768"));
    }

    #[test]
    fn resources_connectors_and_modes() {
        let mut k = kms();
        let c = k.open(Node::Primary, Rights::READ).unwrap();
        let r = k.resources(c).unwrap();
        assert_eq!((r.crtcs, r.connectors, r.encoders), (alloc::vec![0x20], alloc::vec![0x60], alloc::vec![0x40]));
        let conn = k.connector(c, 0x60).unwrap();
        assert_eq!(conn.connection, 1);
        assert_eq!((conn.modes[0].hdisplay, conn.modes[0].vdisplay), (1280, 800));
        assert_ne!(conn.modes[0].kind & MODE_TYPE_PREFERRED, 0);
        assert!(
            conn.modes[1..]
                .iter()
                .all(|m| m.hdisplay <= 1280 && m.vdisplay <= 800 && m.kind & MODE_TYPE_PREFERRED == 0)
        );
        assert_eq!(&conn.modes[0].name[..8], b"1280x800");
        assert_eq!(k.connector(c, 0x61), Err(KmsError::NoEntry));
        assert_eq!(k.crtc(c, 0x60), Err(KmsError::NoEntry), "IDs are typed by range");
        assert_eq!(k.encoder(c, 0x40).unwrap().possible_crtcs, 1);
        assert_eq!(k.get_cap(c, 1), Ok(1));
        assert_eq!(k.get_cap(c, 0x99), Err(KmsError::Invalid));
        assert_eq!(k.set_client_cap(c, 3, 1), Err(KmsError::NotSupported));
        // A read-only client is not the master and cannot allocate.
        assert!(!k.is_master(c));
        assert_eq!(k.create_dumb(c, 64, 64, 32), Err(KmsError::Access));
        k.close(c);
        assert_eq!(k.stats().clients, 0);
    }

    #[test]
    fn rights_and_nodes_gate_every_call() {
        let mut k = kms();
        assert_eq!(k.open(Node::Primary, Rights::WRITE), Err(KmsError::Access), "READ needed to open");
        let render = k.open(Node::Render, Rights::ALL).unwrap();
        assert!(!k.is_master(render));
        assert_eq!(k.resources(render), Err(KmsError::Access));
        assert_eq!(k.create_dumb(render, 64, 64, 32), Err(KmsError::Access));
        assert_eq!(k.get_cap(render, 1), Ok(0), "no dumb buffers on render nodes");
        assert_eq!(k.create_context(render, b"x"), Err(KmsError::NotSupported), "2D-only device");
        let master = k.open(Node::Primary, RW).unwrap();
        let other = k.open(Node::Primary, RW).unwrap();
        assert!(k.is_master(master) && !k.is_master(other));
        // A non-master can allocate and add framebuffers but not mode-set.
        let d = k.create_dumb(other, 64, 32, 32).unwrap();
        let fb = k
            .add_fb(
                other,
                FbRequest {
                    width: 64,
                    height: 32,
                    format: Format::Xrgb8888,
                    pitch: d.pitch,
                    offset: 0,
                    handle: d.handle,
                },
            )
            .unwrap();
        let mode = ModeInfo::new(64, 32, false);
        assert_eq!(k.set_crtc(other, 0x20, Some(fb), (0, 0), &[0x60], Some(mode)), Err(KmsError::NotMaster));
        assert_eq!(k.dirty_fb(other, fb, &[]), Err(KmsError::NotMaster));
        // Handles are per client: the master cannot use `other`'s.
        assert_eq!(k.map_dumb(master, d.handle), Err(KmsError::NoEntry));
        let off = k.map_dumb(other, d.handle).unwrap();
        assert_eq!(k.mmap(master, off, 4096).err(), Some(KmsError::Access));
        // ...nor remove its framebuffer.
        assert_eq!(k.rm_fb(master, fb), Err(KmsError::NoEntry));
        // The master may show another client's framebuffer (IDs are global).
        k.set_crtc(master, 0x20, Some(fb), (0, 0), &[0x60], Some(mode)).unwrap();
        k.close(other);
        assert_eq!(k.crtc(master, 0x20).unwrap().fb, 0, "closing the owner turned the CRTC off");
        assert_eq!(k.device().scanned_out(0), None);
        assert_eq!((k.stats().buffers, k.device().resources()), (0, 0));
        k.close(master);
        k.close(render);
        assert_eq!(k.stats().clients, 0);
    }

    #[test]
    fn vram_claims_master_owner_and_windows() {
        let mut k = Kms::new(SoftGpu::new(&[(1280, 800)])).unwrap();
        let game = k.open_for(Node::Primary, Rights::READ | Rights::WRITE, 77).unwrap();
        let other = k.open_for(Node::Primary, Rights::READ | Rights::WRITE, 78).unwrap();
        assert_eq!(k.master_owner(), Some(77), "the first primary writer is master");
        let d = k.create_dumb(game, 1280, 800, 32).unwrap();
        k.create_dumb(other, 64, 64, 32).unwrap();
        assert_eq!(k.stats().buffer_bytes, d.size + 16384);
        let mem = k.device_mut().alloc(8192).unwrap().remove(0);
        let w = k.device_mut().map_window(&mem).unwrap();
        assert_eq!(k.device().window_pages(), 2);
        assert_eq!(k.device_mut().unmap_window(w, 1), Err(GpuError::Invalid), "the whole window or nothing");
        k.device_mut().unmap_window(w, 2).unwrap();
        assert_eq!(k.device().window_pages(), 0);
        k.close(game);
        assert_eq!((k.master_owner(), k.stats().buffer_bytes), (None, 16384));
        k.close(other);
    }

    #[test]
    fn dumb_buffer_draw_flush_and_teardown() {
        let mut k = kms();
        let c = k.open(Node::Primary, RW).unwrap();
        assert!(k.is_master(c));
        assert_eq!(k.create_dumb(c, 64, 32, 16), Err(KmsError::Invalid), "32 bpp only");
        assert_eq!(k.create_dumb(c, 0, 32, 32), Err(KmsError::Invalid));
        assert_eq!(k.create_dumb(c, 8192, 8192, 32), Err(KmsError::Invalid), "over the size cap");
        let d = k.create_dumb(c, 1280, 800, 32).unwrap();
        assert_eq!((d.pitch, d.size), (5120, 4_096_000));
        let off = k.map_dumb(c, d.handle).unwrap();
        let mem = k.mmap(c, off, d.size).unwrap();
        assert_eq!(mem.iter().map(|m| m.pages()).sum::<usize>(), 1000, "chunks cover the buffer");
        assert!(mem.len() > 1, "more than one 2 MiB chunk");
        assert_eq!(k.mmap(c, off, d.size + 4096).err(), Some(KmsError::Invalid));
        assert_eq!(k.mmap(c, off + 4096, 4096).err(), Some(KmsError::Invalid));
        // Draw through the "mapping": pixel (x, y) = 0x00RRGGBB.
        let px = |x: u32, y: u32| (x & 0xff) << 16 | (y & 0xff) << 8 | 0x40;
        for y in 0..800u32 {
            for x in (0..1280u32).step_by(7) {
                crate::soft::write_pixel(&mem, u64::from(y * 5120 + x * 4), px(x, y));
            }
        }
        let bad =
            FbRequest { width: 1280, height: 800, format: Format::Xrgb8888, pitch: 4096, offset: 0, handle: d.handle };
        assert_eq!(k.add_fb(c, bad), Err(KmsError::Invalid), "pitch must match");
        let fb = k.add_fb(c, FbRequest { pitch: 5120, ..bad }).unwrap();
        assert_eq!(k.add_fb(c, FbRequest { handle: 99, pitch: 5120, ..bad }), Err(KmsError::NoEntry));
        let modes = k.connector(c, 0x60).unwrap().modes;
        assert_eq!(k.set_crtc(c, 0x20, Some(fb), (0, 0), &[0x61], Some(modes[0])), Err(KmsError::Invalid));
        assert_eq!(
            k.set_crtc(c, 0x20, Some(fb), (1, 0), &[0x60], Some(modes[0])),
            Err(KmsError::Invalid),
            "past the fb"
        );
        k.set_crtc(c, 0x20, Some(fb), (0, 0), &[0x60], Some(modes[0])).unwrap();
        let crtc = k.crtc(c, 0x20).unwrap();
        assert_eq!((crtc.fb, crtc.mode.map(|m| m.hdisplay)), (fb, Some(1280)));
        assert_eq!(k.encoder(c, 0x40).unwrap().crtc, 0x20);
        k.dirty_fb(c, fb, &[]).unwrap();
        let shown = k.device().scanned_out(0).unwrap();
        for (x, y) in [(0, 0), (7, 3), (1274, 799), (637, 400)] {
            assert_eq!(k.device().screen_pixel(shown, x, y), Some(px(x, y)), "({x}, {y})");
        }
        // A clipped flush only updates its area.
        crate::soft::write_pixel(&mem, 0, 0x00ff_ffff);
        crate::soft::write_pixel(&mem, 5120 * 10 + 14 * 4, 0x00ff_ffff);
        k.dirty_fb(c, fb, &[Rect::new(0, 0, 1, 1)]).unwrap();
        assert_eq!(k.device().screen_pixel(shown, 0, 0), Some(0x00ff_ffff));
        assert_eq!(k.device().screen_pixel(shown, 14, 10), Some(px(14, 10)), "outside the clip: unchanged");
        assert_eq!(k.stats().flushes, 2);
        // The fb holds the buffer: destroying the handle keeps it alive.
        k.close_handle(c, d.handle).unwrap();
        assert_eq!(k.close_handle(c, d.handle), Err(KmsError::NoEntry));
        assert_eq!(k.stats().buffers, 1);
        assert_eq!(k.get_fb(c, fb).unwrap().handle, 0);
        k.rm_fb(c, fb).unwrap();
        assert_eq!(k.device().scanned_out(0), None, "RMFB turned the CRTC off");
        assert_eq!((k.stats().buffers, k.stats().framebuffers, k.device().resources()), (0, 0, 0));
        // The process mapping still holds its pages.
        assert!(mem.iter().all(|m| m.handles() == 1));
        k.close(c);
        assert_eq!(k.stats().clients, 0);
    }

    #[test]
    fn mastership_passes_on_close_and_disable_works() {
        let mut k = kms();
        let a = k.open(Node::Primary, RW).unwrap();
        let b = k.open(Node::Primary, RW).unwrap();
        assert_eq!(k.set_master(b, true), Err(KmsError::Busy));
        k.close(a);
        assert!(!k.is_master(b), "no automatic hand-over");
        k.set_master(b, true).unwrap();
        k.set_master(b, false).unwrap();
        assert_eq!(k.set_master(b, false), Err(KmsError::Invalid));
        let c = k.open(Node::Primary, RW).unwrap();
        assert!(k.is_master(c), "next writer to open becomes master");
        let d = k.create_dumb(c, 640, 480, 32).unwrap();
        let fb = k
            .add_fb(
                c,
                FbRequest {
                    width: 640,
                    height: 480,
                    format: Format::Xrgb8888,
                    pitch: d.pitch,
                    offset: 0,
                    handle: d.handle,
                },
            )
            .unwrap();
        let mode = ModeInfo::new(640, 480, false);
        k.set_crtc(c, 0x20, Some(fb), (0, 0), &[0x60], Some(mode)).unwrap();
        assert_eq!(k.stats().active_crtcs, 1);
        assert_eq!(k.set_crtc(c, 0x20, None, (0, 0), &[0x60], None), Err(KmsError::Invalid));
        k.set_crtc(c, 0x20, None, (0, 0), &[], None).unwrap();
        assert_eq!(k.stats().active_crtcs, 0);
        assert_eq!(k.device().scanned_out(0), None);
        // Re-enable keeping no fb: refused (none current).
        assert_eq!(k.set_crtc(c, 0x20, None, (0, 0), &[0x60], Some(mode)), Err(KmsError::Invalid));
        k.close(b);
        k.close(c);
        assert_eq!((k.stats().clients, k.stats().buffers, k.device().resources()), (0, 0, 0));
    }
}
