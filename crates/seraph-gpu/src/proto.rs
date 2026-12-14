//! VirtIO-GPU control-queue wire format (VirtIO 1.2 §5.7.6), little-endian.
//!
//! Every request starts with a 24-byte [`CtrlHdr`]; every response too.
//! Encoding builds a byte vector the driver copies into its command page;
//! decoding works on the bytes copied back out of the response page, with
//! every length checked (a device is not trusted to answer well-formed).
//! 3D commands (contexts, 3D resources, SUBMIT_3D) are encoded here too so a
//! VirGL render queue can reuse the same transport.

use alloc::vec::Vec;

use crate::{GpuError, Rect, le32, put32, put64};

/// Size of [`CtrlHdr`].
pub const HDR_LEN: usize = 24;
/// Most scanouts a device may report.
pub const MAX_SCANOUTS: usize = 16;

// 2D commands.
/// `VIRTIO_GPU_CMD_GET_DISPLAY_INFO`.
pub const CMD_GET_DISPLAY_INFO: u32 = 0x0100;
/// `VIRTIO_GPU_CMD_RESOURCE_CREATE_2D`.
pub const CMD_RESOURCE_CREATE_2D: u32 = 0x0101;
/// `VIRTIO_GPU_CMD_RESOURCE_UNREF`.
pub const CMD_RESOURCE_UNREF: u32 = 0x0102;
/// `VIRTIO_GPU_CMD_SET_SCANOUT`.
pub const CMD_SET_SCANOUT: u32 = 0x0103;
/// `VIRTIO_GPU_CMD_RESOURCE_FLUSH`.
pub const CMD_RESOURCE_FLUSH: u32 = 0x0104;
/// `VIRTIO_GPU_CMD_TRANSFER_TO_HOST_2D`.
pub const CMD_TRANSFER_TO_HOST_2D: u32 = 0x0105;
/// `VIRTIO_GPU_CMD_RESOURCE_ATTACH_BACKING`.
pub const CMD_RESOURCE_ATTACH_BACKING: u32 = 0x0106;
/// `VIRTIO_GPU_CMD_RESOURCE_DETACH_BACKING`.
pub const CMD_RESOURCE_DETACH_BACKING: u32 = 0x0107;
/// `VIRTIO_GPU_CMD_GET_CAPSET_INFO`.
pub const CMD_GET_CAPSET_INFO: u32 = 0x0108;
/// `VIRTIO_GPU_CMD_GET_CAPSET`.
pub const CMD_GET_CAPSET: u32 = 0x0109;
/// `VIRTIO_GPU_CMD_GET_EDID`.
pub const CMD_GET_EDID: u32 = 0x010a;
// 3D commands.
/// `VIRTIO_GPU_CMD_CTX_CREATE`.
pub const CMD_CTX_CREATE: u32 = 0x0200;
/// `VIRTIO_GPU_CMD_CTX_DESTROY`.
pub const CMD_CTX_DESTROY: u32 = 0x0201;
/// `VIRTIO_GPU_CMD_CTX_ATTACH_RESOURCE`.
pub const CMD_CTX_ATTACH_RESOURCE: u32 = 0x0202;
/// `VIRTIO_GPU_CMD_CTX_DETACH_RESOURCE`.
pub const CMD_CTX_DETACH_RESOURCE: u32 = 0x0203;
/// `VIRTIO_GPU_CMD_RESOURCE_CREATE_3D`.
pub const CMD_RESOURCE_CREATE_3D: u32 = 0x0204;
/// `VIRTIO_GPU_CMD_SUBMIT_3D`.
pub const CMD_SUBMIT_3D: u32 = 0x0207;

// Responses.
/// `VIRTIO_GPU_RESP_OK_NODATA`.
pub const RESP_OK_NODATA: u32 = 0x1100;
/// `VIRTIO_GPU_RESP_OK_DISPLAY_INFO`.
pub const RESP_OK_DISPLAY_INFO: u32 = 0x1101;
/// `VIRTIO_GPU_RESP_OK_CAPSET_INFO`.
pub const RESP_OK_CAPSET_INFO: u32 = 0x1102;
/// `VIRTIO_GPU_RESP_OK_EDID`.
pub const RESP_OK_EDID: u32 = 0x1104;
/// `VIRTIO_GPU_RESP_ERR_UNSPEC`.
pub const RESP_ERR_UNSPEC: u32 = 0x1200;
/// `VIRTIO_GPU_RESP_ERR_OUT_OF_MEMORY`.
pub const RESP_ERR_OUT_OF_MEMORY: u32 = 0x1201;
/// `VIRTIO_GPU_RESP_ERR_INVALID_SCANOUT_ID`.
pub const RESP_ERR_INVALID_SCANOUT_ID: u32 = 0x1202;
/// `VIRTIO_GPU_RESP_ERR_INVALID_RESOURCE_ID`.
pub const RESP_ERR_INVALID_RESOURCE_ID: u32 = 0x1203;
/// `VIRTIO_GPU_RESP_ERR_INVALID_CONTEXT_ID`.
pub const RESP_ERR_INVALID_CONTEXT_ID: u32 = 0x1204;
/// `VIRTIO_GPU_RESP_ERR_INVALID_PARAMETER`.
pub const RESP_ERR_INVALID_PARAMETER: u32 = 0x1205;

/// `VIRTIO_GPU_FLAG_FENCE`.
pub const FLAG_FENCE: u32 = 1;

/// `VIRTIO_GPU_FORMAT_B8G8R8A8_UNORM` (DRM ARGB8888 on little-endian).
pub const FORMAT_B8G8R8A8: u32 = 1;
/// `VIRTIO_GPU_FORMAT_B8G8R8X8_UNORM` (DRM XRGB8888 on little-endian).
pub const FORMAT_B8G8R8X8: u32 = 2;

/// Name of a response type, for logs.
pub fn response_name(t: u32) -> &'static str {
    match t {
        RESP_OK_NODATA => "OK_NODATA",
        RESP_OK_DISPLAY_INFO => "OK_DISPLAY_INFO",
        RESP_OK_CAPSET_INFO => "OK_CAPSET_INFO",
        RESP_OK_EDID => "OK_EDID",
        RESP_ERR_UNSPEC => "ERR_UNSPEC",
        RESP_ERR_OUT_OF_MEMORY => "ERR_OUT_OF_MEMORY",
        RESP_ERR_INVALID_SCANOUT_ID => "ERR_INVALID_SCANOUT_ID",
        RESP_ERR_INVALID_RESOURCE_ID => "ERR_INVALID_RESOURCE_ID",
        RESP_ERR_INVALID_CONTEXT_ID => "ERR_INVALID_CONTEXT_ID",
        RESP_ERR_INVALID_PARAMETER => "ERR_INVALID_PARAMETER",
        _ => "unknown",
    }
}

/// `virtio_gpu_ctrl_hdr`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CtrlHdr {
    /// Command or response type.
    pub kind: u32,
    /// `FLAG_FENCE`, ...
    pub flags: u32,
    /// Fence to signal when done (with `FLAG_FENCE`).
    pub fence_id: u64,
    /// 3D context.
    pub ctx_id: u32,
    /// Ring index (with `VIRTIO_GPU_FLAG_INFO_RING_IDX`).
    pub ring_idx: u8,
}

impl CtrlHdr {
    /// A plain request header of `kind`.
    pub const fn new(kind: u32) -> Self {
        Self { kind, flags: 0, fence_id: 0, ctx_id: 0, ring_idx: 0 }
    }

    fn encode(&self, v: &mut Vec<u8>) {
        put32(v, self.kind);
        put32(v, self.flags);
        put64(v, self.fence_id);
        put32(v, self.ctx_id);
        v.extend_from_slice(&[self.ring_idx, 0, 0, 0]);
    }

    /// Decode the first 24 bytes.
    pub fn decode(b: &[u8]) -> Option<Self> {
        if b.len() < HDR_LEN {
            return None;
        }
        Some(Self {
            kind: le32(b, 0),
            flags: le32(b, 4),
            fence_id: u64::from(le32(b, 8)) | (u64::from(le32(b, 12)) << 32),
            ctx_id: le32(b, 16),
            ring_idx: b[20],
        })
    }
}

/// One `virtio_gpu_mem_entry` of an ATTACH_BACKING command.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MemEntry {
    /// Device (IOVA) address.
    pub addr: u64,
    /// Bytes.
    pub length: u32,
}

/// A control-queue request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Command {
    /// Query scanouts.
    GetDisplayInfo,
    /// Read the EDID of a scanout.
    GetEdid {
        /// Scanout.
        scanout: u32,
    },
    /// Create a host-side 2D resource.
    ResourceCreate2d {
        /// Resource ID (nonzero, chosen by the driver).
        resource: u32,
        /// `FORMAT_*`.
        format: u32,
        /// Pixels.
        width: u32,
        /// Pixels.
        height: u32,
    },
    /// Destroy a resource.
    ResourceUnref {
        /// Resource.
        resource: u32,
    },
    /// Show `rect` of a resource on a scanout (resource 0 disables it).
    SetScanout {
        /// Area of the resource.
        rect: Rect,
        /// Scanout.
        scanout: u32,
        /// Resource (0: off).
        resource: u32,
    },
    /// Push `rect` of a resource to the displays showing it.
    ResourceFlush {
        /// Area.
        rect: Rect,
        /// Resource.
        resource: u32,
    },
    /// Copy `rect` from the guest backing (at byte `offset`) to the host resource.
    TransferToHost2d {
        /// Area.
        rect: Rect,
        /// Byte offset of the rectangle's first pixel in the backing.
        offset: u64,
        /// Resource.
        resource: u32,
    },
    /// Give a resource guest memory (scatter list of device addresses).
    ResourceAttachBacking {
        /// Resource.
        resource: u32,
        /// Pages, as IOVA runs.
        entries: Vec<MemEntry>,
    },
    /// Take the guest memory away again.
    ResourceDetachBacking {
        /// Resource.
        resource: u32,
    },
    /// Capability set info (3D).
    GetCapsetInfo {
        /// Index.
        index: u32,
    },
    /// Create a 3D rendering context.
    CtxCreate {
        /// Context ID.
        ctx: u32,
        /// `VIRTIO_GPU_CONTEXT_INIT_CAPSET_ID_MASK` bits (0: default).
        context_init: u32,
        /// Debug name (at most 64 bytes).
        name: Vec<u8>,
    },
    /// Destroy a 3D context.
    CtxDestroy {
        /// Context ID.
        ctx: u32,
    },
    /// Submit a 3D command buffer (inline after the fixed fields, as the
    /// spec defines).
    Submit3d {
        /// Context ID.
        ctx: u32,
        /// Command stream bytes.
        commands: Vec<u8>,
    },
}

impl Command {
    /// The request type code.
    pub fn kind(&self) -> u32 {
        match self {
            Command::GetDisplayInfo => CMD_GET_DISPLAY_INFO,
            Command::GetEdid { .. } => CMD_GET_EDID,
            Command::ResourceCreate2d { .. } => CMD_RESOURCE_CREATE_2D,
            Command::ResourceUnref { .. } => CMD_RESOURCE_UNREF,
            Command::SetScanout { .. } => CMD_SET_SCANOUT,
            Command::ResourceFlush { .. } => CMD_RESOURCE_FLUSH,
            Command::TransferToHost2d { .. } => CMD_TRANSFER_TO_HOST_2D,
            Command::ResourceAttachBacking { .. } => CMD_RESOURCE_ATTACH_BACKING,
            Command::ResourceDetachBacking { .. } => CMD_RESOURCE_DETACH_BACKING,
            Command::GetCapsetInfo { .. } => CMD_GET_CAPSET_INFO,
            Command::CtxCreate { .. } => CMD_CTX_CREATE,
            Command::CtxDestroy { .. } => CMD_CTX_DESTROY,
            Command::Submit3d { .. } => CMD_SUBMIT_3D,
        }
    }

    /// The 3D context a command runs in (header `ctx_id`).
    fn ctx(&self) -> u32 {
        match self {
            Command::CtxCreate { ctx, .. } | Command::CtxDestroy { ctx } | Command::Submit3d { ctx, .. } => *ctx,
            _ => 0,
        }
    }

    /// Wire bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(64);
        let mut hdr = CtrlHdr::new(self.kind());
        hdr.ctx_id = self.ctx();
        hdr.encode(&mut v);
        let rect = |v: &mut Vec<u8>, r: &Rect| {
            put32(v, r.x);
            put32(v, r.y);
            put32(v, r.width);
            put32(v, r.height);
        };
        match self {
            Command::GetDisplayInfo => {}
            Command::GetEdid { scanout } => {
                put32(&mut v, *scanout);
                put32(&mut v, 0);
            }
            Command::ResourceCreate2d { resource, format, width, height } => {
                for x in [*resource, *format, *width, *height] {
                    put32(&mut v, x);
                }
            }
            Command::ResourceUnref { resource } | Command::ResourceDetachBacking { resource } => {
                put32(&mut v, *resource);
                put32(&mut v, 0);
            }
            Command::SetScanout { rect: r, scanout, resource } => {
                rect(&mut v, r);
                put32(&mut v, *scanout);
                put32(&mut v, *resource);
            }
            Command::ResourceFlush { rect: r, resource } => {
                rect(&mut v, r);
                put32(&mut v, *resource);
                put32(&mut v, 0);
            }
            Command::TransferToHost2d { rect: r, offset, resource } => {
                rect(&mut v, r);
                put64(&mut v, *offset);
                put32(&mut v, *resource);
                put32(&mut v, 0);
            }
            Command::ResourceAttachBacking { resource, entries } => {
                put32(&mut v, *resource);
                put32(&mut v, entries.len() as u32);
                for e in entries {
                    put64(&mut v, e.addr);
                    put32(&mut v, e.length);
                    put32(&mut v, 0);
                }
            }
            Command::GetCapsetInfo { index } => {
                put32(&mut v, *index);
                put32(&mut v, 0);
            }
            Command::CtxCreate { name, context_init, .. } => {
                let n = name.len().min(64);
                put32(&mut v, n as u32);
                put32(&mut v, *context_init);
                let mut debug = [0u8; 64];
                debug[..n].copy_from_slice(&name[..n]);
                v.extend_from_slice(&debug);
            }
            Command::CtxDestroy { .. } => {}
            Command::Submit3d { commands, .. } => {
                put32(&mut v, commands.len() as u32);
                put32(&mut v, 0);
                v.extend_from_slice(commands);
            }
        }
        v
    }

    /// Bytes the device's response to this command occupies at most.
    pub fn response_len(&self) -> usize {
        match self {
            Command::GetDisplayInfo => HDR_LEN + MAX_SCANOUTS * 24,
            Command::GetEdid { .. } => HDR_LEN + 8 + 1024,
            Command::GetCapsetInfo { .. } => HDR_LEN + 16,
            _ => HDR_LEN,
        }
    }

    /// Decode a request (the simulated device and tests use this).
    pub fn decode(b: &[u8]) -> Option<Self> {
        let hdr = CtrlHdr::decode(b)?;
        let w = |i: usize| -> Option<u32> { (b.len() >= HDR_LEN + 4 * (i + 1)).then(|| le32(b, HDR_LEN + 4 * i)) };
        let rect = || -> Option<Rect> { Some(Rect::new(w(0)?, w(1)?, w(2)?, w(3)?)) };
        Some(match hdr.kind {
            CMD_GET_DISPLAY_INFO => Command::GetDisplayInfo,
            CMD_GET_EDID => Command::GetEdid { scanout: w(0)? },
            CMD_RESOURCE_CREATE_2D => {
                Command::ResourceCreate2d { resource: w(0)?, format: w(1)?, width: w(2)?, height: w(3)? }
            }
            CMD_RESOURCE_UNREF => Command::ResourceUnref { resource: w(0)? },
            CMD_RESOURCE_DETACH_BACKING => Command::ResourceDetachBacking { resource: w(0)? },
            CMD_SET_SCANOUT => Command::SetScanout { rect: rect()?, scanout: w(4)?, resource: w(5)? },
            CMD_RESOURCE_FLUSH => Command::ResourceFlush { rect: rect()?, resource: w(4)? },
            CMD_TRANSFER_TO_HOST_2D => Command::TransferToHost2d {
                rect: rect()?,
                offset: u64::from(w(4)?) | (u64::from(w(5)?) << 32),
                resource: w(6)?,
            },
            CMD_RESOURCE_ATTACH_BACKING => {
                let (resource, n) = (w(0)?, w(1)? as usize);
                let base = HDR_LEN + 8;
                if n > 4096 || b.len() < base + n * 16 {
                    return None;
                }
                let entries = (0..n)
                    .map(|i| {
                        let o = base + i * 16;
                        MemEntry {
                            addr: u64::from(le32(b, o)) | (u64::from(le32(b, o + 4)) << 32),
                            length: le32(b, o + 8),
                        }
                    })
                    .collect();
                Command::ResourceAttachBacking { resource, entries }
            }
            CMD_GET_CAPSET_INFO => Command::GetCapsetInfo { index: w(0)? },
            CMD_CTX_CREATE => {
                let n = (w(0)? as usize).min(64);
                let name = b.get(HDR_LEN + 8..HDR_LEN + 8 + n)?.to_vec();
                Command::CtxCreate { ctx: hdr.ctx_id, context_init: w(1)?, name }
            }
            CMD_CTX_DESTROY => Command::CtxDestroy { ctx: hdr.ctx_id },
            CMD_SUBMIT_3D => {
                let n = w(0)? as usize;
                let commands = b.get(HDR_LEN + 8..HDR_LEN + 8 + n)?.to_vec();
                Command::Submit3d { ctx: hdr.ctx_id, commands }
            }
            _ => return None,
        })
    }
}

/// A control-queue response.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Response {
    /// `OK_NODATA`.
    Ok,
    /// `OK_DISPLAY_INFO`: `(rect, enabled)` per scanout.
    DisplayInfo(Vec<(Rect, bool)>),
    /// `OK_EDID`: the EDID bytes.
    Edid(Vec<u8>),
    /// `OK_CAPSET_INFO`: `(capset id, max version, max size)`.
    CapsetInfo(u32, u32, u32),
    /// An error response type.
    Err(u32),
}

impl Response {
    /// Decode `b` (the bytes the device wrote, `written` of them valid).
    pub fn decode(b: &[u8], written: usize) -> Result<Self, GpuError> {
        let b = b.get(..written.min(b.len())).ok_or(GpuError::BadResponse)?;
        let hdr = CtrlHdr::decode(b).ok_or(GpuError::BadResponse)?;
        Ok(match hdr.kind {
            RESP_OK_NODATA => Response::Ok,
            RESP_OK_DISPLAY_INFO => {
                if b.len() < HDR_LEN + MAX_SCANOUTS * 24 {
                    return Err(GpuError::BadResponse);
                }
                Response::DisplayInfo(
                    (0..MAX_SCANOUTS)
                        .map(|i| {
                            let o = HDR_LEN + i * 24;
                            (
                                Rect::new(le32(b, o), le32(b, o + 4), le32(b, o + 8), le32(b, o + 12)),
                                le32(b, o + 16) != 0,
                            )
                        })
                        .collect(),
                )
            }
            RESP_OK_EDID => {
                let size = le32(b, HDR_LEN) as usize;
                let edid = b.get(HDR_LEN + 8..HDR_LEN + 8 + size.min(1024)).ok_or(GpuError::BadResponse)?;
                Response::Edid(edid.to_vec())
            }
            RESP_OK_CAPSET_INFO => {
                if b.len() < HDR_LEN + 12 {
                    return Err(GpuError::BadResponse);
                }
                Response::CapsetInfo(le32(b, HDR_LEN), le32(b, HDR_LEN + 4), le32(b, HDR_LEN + 8))
            }
            t @ RESP_ERR_UNSPEC..=RESP_ERR_INVALID_PARAMETER => Response::Err(t),
            _ => return Err(GpuError::BadResponse),
        })
    }

    /// Encode (the simulated device uses this).
    pub fn encode(&self) -> Vec<u8> {
        let mut v = Vec::new();
        let kind = match self {
            Response::Ok => RESP_OK_NODATA,
            Response::DisplayInfo(_) => RESP_OK_DISPLAY_INFO,
            Response::Edid(_) => RESP_OK_EDID,
            Response::CapsetInfo(..) => RESP_OK_CAPSET_INFO,
            Response::Err(t) => *t,
        };
        CtrlHdr::new(kind).encode(&mut v);
        match self {
            Response::DisplayInfo(d) => {
                for i in 0..MAX_SCANOUTS {
                    let (r, on) = d.get(i).copied().unwrap_or_default();
                    for x in [r.x, r.y, r.width, r.height, u32::from(on), 0] {
                        put32(&mut v, x);
                    }
                }
            }
            Response::Edid(e) => {
                put32(&mut v, e.len() as u32);
                put32(&mut v, 0);
                let mut block = [0u8; 1024];
                let n = e.len().min(1024);
                block[..n].copy_from_slice(&e[..n]);
                v.extend_from_slice(&block);
            }
            Response::CapsetInfo(id, ver, size) => {
                for x in [*id, *ver, *size, 0] {
                    put32(&mut v, x);
                }
            }
            Response::Ok | Response::Err(_) => {}
        }
        v
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn command_layouts_match_the_spec() {
        // Sizes from the VirtIO spec structs.
        let cases: [(Command, usize); 9] = [
            (Command::GetDisplayInfo, 24),
            (Command::ResourceCreate2d { resource: 1, format: FORMAT_B8G8R8X8, width: 64, height: 32 }, 40),
            (Command::ResourceUnref { resource: 1 }, 32),
            (Command::SetScanout { rect: Rect::new(0, 0, 64, 32), scanout: 0, resource: 1 }, 48),
            (Command::ResourceFlush { rect: Rect::new(0, 0, 64, 32), resource: 1 }, 48),
            (Command::TransferToHost2d { rect: Rect::new(0, 0, 64, 32), offset: 0, resource: 1 }, 56),
            (
                Command::ResourceAttachBacking {
                    resource: 1,
                    entries: alloc::vec![MemEntry { addr: 0x1000, length: 4096 }],
                },
                48,
            ),
            (Command::ResourceDetachBacking { resource: 1 }, 32),
            (Command::CtxCreate { ctx: 3, context_init: 0, name: b"aetherion".to_vec() }, 96),
        ];
        for (c, len) in cases {
            let b = c.encode();
            assert_eq!(b.len(), len, "{c:?}");
            assert_eq!(le32(&b, 0), c.kind());
            assert_eq!(Command::decode(&b).as_ref(), Some(&c), "round trip");
        }
        // Field offsets of SET_SCANOUT and TRANSFER_TO_HOST_2D.
        let b = Command::SetScanout { rect: Rect::new(1, 2, 3, 4), scanout: 5, resource: 6 }.encode();
        assert_eq!(
            [le32(&b, 24), le32(&b, 28), le32(&b, 32), le32(&b, 36), le32(&b, 40), le32(&b, 44)],
            [1, 2, 3, 4, 5, 6]
        );
        let b = Command::TransferToHost2d { rect: Rect::new(0, 0, 8, 8), offset: 0x1_0000_0040, resource: 9 }.encode();
        assert_eq!((le32(&b, 40), le32(&b, 44), le32(&b, 48)), (0x40, 1, 9));
        let b = Command::CtxCreate { ctx: 7, context_init: 0, name: alloc::vec![] }.encode();
        assert_eq!(le32(&b, 16), 7, "ctx_id in the header");
    }

    #[test]
    fn responses_are_length_checked() {
        let info = Response::DisplayInfo(alloc::vec![(Rect::new(0, 0, 1280, 800), true)]);
        let b = info.encode();
        assert_eq!(b.len(), 24 + 16 * 24);
        let Response::DisplayInfo(d) = Response::decode(&b, b.len()).unwrap() else { panic!() };
        assert_eq!(d[0], (Rect::new(0, 0, 1280, 800), true));
        assert!(!d[1].1);
        // Truncated by the device: refused, not read past.
        assert_eq!(Response::decode(&b, 100), Err(GpuError::BadResponse));
        assert_eq!(Response::decode(&b, 10), Err(GpuError::BadResponse));
        let e = Response::Err(RESP_ERR_INVALID_RESOURCE_ID).encode();
        assert_eq!(Response::decode(&e, 24), Ok(Response::Err(RESP_ERR_INVALID_RESOURCE_ID)));
        let mut junk = Response::Ok.encode();
        junk[0] = 0x77;
        assert_eq!(Response::decode(&junk, 24), Err(GpuError::BadResponse));
        let edid = Response::Edid(alloc::vec![0, 0xff, 0xff, 0xff]).encode();
        assert_eq!(Response::decode(&edid, edid.len()), Ok(Response::Edid(alloc::vec![0, 0xff, 0xff, 0xff])));
    }
}
