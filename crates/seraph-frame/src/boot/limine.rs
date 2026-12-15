//! Limine Boot Protocol (base revision 3) request/response definitions and
//! parsing. Layouts mirror `limine.h` from the Limine 8.x release.

use core::cell::UnsafeCell;
use core::ptr;

use super::{BootInfo, BootMedium, MAX_MEMORY_REGIONS, MAX_MODULES, MediaKind, MemoryKind, MemoryRegion, Module};
use crate::framebuffer::{Framebuffer, PixelFormat};

const BASE_REVISION: u64 = 3;
const COMMON_MAGIC: [u64; 2] = [0xc7b1_dd30_df4c_8b88, 0x0a82_e883_a194_f07b];

const fn request_id(a: u64, b: u64) -> [u64; 4] {
    [COMMON_MAGIC[0], COMMON_MAGIC[1], a, b]
}

/// Storage the bootloader writes to before `_start`. `UnsafeCell` keeps it in a
/// writable section and stops the compiler from constant-folding its contents.
#[repr(transparent)]
struct Bootloader<T>(UnsafeCell<T>);

// SAFETY: the bootloader writes these values before any kernel code runs; after
// that they are only read (volatile), so there are no data races.
unsafe impl<T> Sync for Bootloader<T> {}

impl<T: Copy> Bootloader<T> {
    const fn new(v: T) -> Self {
        Self(UnsafeCell::new(v))
    }

    fn read(&self) -> T {
        // SAFETY: the pointer comes from a live static, so it is valid, aligned
        // and initialised. Volatile because the write happened outside Rust.
        unsafe { ptr::read_volatile(self.0.get()) }
    }
}

#[repr(C)]
struct Request<R> {
    id: [u64; 4],
    revision: u64,
    response: *const R,
}

impl<R> Clone for Request<R> {
    fn clone(&self) -> Self {
        *self
    }
}
impl<R> Copy for Request<R> {}

impl<R> Request<R> {
    const fn new(id: [u64; 4]) -> Bootloader<Self> {
        Bootloader::new(Self { id, revision: 0, response: ptr::null() })
    }
}

#[repr(C)]
struct BootloaderInfoResponse {
    revision: u64,
    name: *const u8,
    version: *const u8,
}

#[repr(C)]
struct HhdmResponse {
    revision: u64,
    offset: u64,
}

#[repr(C)]
struct MemmapEntry {
    base: u64,
    length: u64,
    kind: u64,
}

#[repr(C)]
struct MemmapResponse {
    revision: u64,
    entry_count: u64,
    entries: *const *const MemmapEntry,
}

#[repr(C)]
struct LimineFramebuffer {
    address: *mut u8,
    width: u64,
    height: u64,
    pitch: u64,
    bpp: u16,
    memory_model: u8,
    red_mask_size: u8,
    red_mask_shift: u8,
    green_mask_size: u8,
    green_mask_shift: u8,
    blue_mask_size: u8,
    blue_mask_shift: u8,
    unused: [u8; 7],
    edid_size: u64,
    edid: *const u8,
}

#[repr(C)]
struct FramebufferResponse {
    revision: u64,
    framebuffer_count: u64,
    framebuffers: *const *const LimineFramebuffer,
}

const LIMINE_FRAMEBUFFER_RGB: u8 = 1;

// ---------------------------------------------------------------------------
// The request block. The linker script KEEPs these sections, in this order.
// ---------------------------------------------------------------------------

#[used]
#[unsafe(link_section = ".limine_requests_start")]
static REQUESTS_START_MARKER: Bootloader<[u64; 4]> =
    Bootloader::new([0xf6b8_f4b3_9de7_d1ae, 0xfab9_1a69_40fc_b9cf, 0x785c_6ed0_15d3_e316, 0x181e_920a_7852_b9d9]);

#[used]
#[unsafe(link_section = ".limine_requests")]
static BASE_REVISION_TAG: Bootloader<[u64; 3]> =
    Bootloader::new([0xf956_2b2d_5c95_a6c8, 0x6a7b_3849_4453_6bdc, BASE_REVISION]);

#[used]
#[unsafe(link_section = ".limine_requests")]
static BOOTLOADER_INFO_REQUEST: Bootloader<Request<BootloaderInfoResponse>> =
    Request::new(request_id(0xf550_38d8_e2a1_202f, 0x2794_26fc_f5f5_9740));

#[used]
#[unsafe(link_section = ".limine_requests")]
static HHDM_REQUEST: Bootloader<Request<HhdmResponse>> =
    Request::new(request_id(0x48dc_f1cb_8ad2_b852, 0x6398_4e95_9a98_244b));

#[used]
#[unsafe(link_section = ".limine_requests")]
static MEMMAP_REQUEST: Bootloader<Request<MemmapResponse>> =
    Request::new(request_id(0x67cf_3d9d_378a_806f, 0xe304_acdf_c50c_3c62));

#[used]
#[unsafe(link_section = ".limine_requests")]
static FRAMEBUFFER_REQUEST: Bootloader<Request<FramebufferResponse>> =
    Request::new(request_id(0x9d58_27dc_d881_dd75, 0xa314_8604_f6fa_b11b));

#[repr(C)]
struct PagingModeResponse {
    revision: u64,
    mode: u64,
}

#[repr(C)]
struct PagingModeRequest {
    id: [u64; 4],
    revision: u64,
    response: *const PagingModeResponse,
    mode: u64,
    max_mode: u64,
    min_mode: u64,
}

impl Clone for PagingModeRequest {
    fn clone(&self) -> Self {
        *self
    }
}
impl Copy for PagingModeRequest {}

const LIMINE_PAGING_MODE_4LVL: u64 = 0;
const LIMINE_PAGING_MODE_5LVL: u64 = 1;

/// Prefer 5-level paging (LA57) when the CPU has it; accept 4-level otherwise.
#[used]
#[unsafe(link_section = ".limine_requests")]
static PAGING_MODE_REQUEST: Bootloader<PagingModeRequest> = Bootloader::new(PagingModeRequest {
    id: request_id(0x95c1_a0ed_ab09_44cb, 0xa4e5_cb38_42f7_488a),
    revision: 1,
    response: ptr::null(),
    mode: LIMINE_PAGING_MODE_5LVL,
    max_mode: LIMINE_PAGING_MODE_5LVL,
    min_mode: LIMINE_PAGING_MODE_4LVL,
});

#[repr(C)]
struct RsdpResponse {
    revision: u64,
    /// Physical address (base revision >= 3).
    address: u64,
}

#[used]
#[unsafe(link_section = ".limine_requests")]
static RSDP_REQUEST: Bootloader<Request<RsdpResponse>> =
    Request::new(request_id(0xc5e7_7b6b_397e_7b43, 0x2763_7845_accd_cf3c));

#[repr(C)]
struct MpInfo {
    processor_id: u32,
    lapic_id: u32,
    reserved: u64,
    goto_address: u64,
    extra_argument: u64,
}

#[repr(C)]
struct MpResponse {
    revision: u64,
    flags: u32,
    bsp_lapic_id: u32,
    cpu_count: u64,
    cpus: *const *mut MpInfo,
}

#[repr(C)]
struct MpRequest {
    id: [u64; 4],
    revision: u64,
    response: *const MpResponse,
    flags: u64,
}

impl Clone for MpRequest {
    fn clone(&self) -> Self {
        *self
    }
}
impl Copy for MpRequest {}

/// Request flag / response flag: x2APIC enabled on every CPU.
const LIMINE_MP_X2APIC: u64 = 1;

/// Ask for the CPU list, with every CPU switched to x2APIC mode if possible.
#[used]
#[unsafe(link_section = ".limine_requests")]
static MP_REQUEST: Bootloader<MpRequest> = Bootloader::new(MpRequest {
    id: request_id(0x95a6_7b81_9a1b_857e, 0xa0b6_1b72_3b6a_73e0),
    revision: 0,
    response: ptr::null(),
    flags: LIMINE_MP_X2APIC,
});

/// `struct limine_file` (the fields Aetherion reads come first).
#[repr(C)]
struct LimineFile {
    revision: u64,
    address: *const u8,
    size: u64,
    path: *const u8,
    cmdline: *const u8,
    media_type: u32,
    unused: u32,
    tftp_ip: u32,
    tftp_port: u32,
    partition_index: u32,
    mbr_disk_id: u32,
    gpt_disk_uuid: [u8; 16],
    gpt_part_uuid: [u8; 16],
    part_uuid: [u8; 16],
}

#[repr(C)]
struct ModuleResponse {
    revision: u64,
    module_count: u64,
    modules: *const *const LimineFile,
}

/// Files listed as `module_path:` in `limine.conf` (request revision 0: no
/// internal modules).
#[used]
#[unsafe(link_section = ".limine_requests")]
static MODULE_REQUEST: Bootloader<Request<ModuleResponse>> =
    Request::new(request_id(0x3e7e_2797_02be_32af, 0xca1c_4f3b_d128_0cee));

#[repr(C)]
struct ExecutableFileResponse {
    revision: u64,
    executable_file: *const LimineFile,
}

/// The kernel file itself: where Limine loaded it from (media type,
/// partition, GPT disk and partition GUIDs).
#[used]
#[unsafe(link_section = ".limine_requests")]
static EXECUTABLE_FILE_REQUEST: Bootloader<Request<ExecutableFileResponse>> =
    Request::new(request_id(0xad97_e90e_83f1_ed67, 0x31eb_5d1c_5ff2_3b69));

#[used]
#[unsafe(link_section = ".limine_requests_end")]
static REQUESTS_END_MARKER: Bootloader<[u64; 2]> = Bootloader::new([0xadc0_e053_1bb1_0d03, 0x9572_709f_3176_4c62]);

/// Physical address of the ACPI RSDP, if the bootloader found one.
pub(crate) fn rsdp() -> Option<u64> {
    response(&RSDP_REQUEST).map(|r| r.address).filter(|&a| a != 0)
}

/// One CPU from the MP response.
#[derive(Clone, Copy)]
pub(crate) struct MpCpu {
    info: *mut MpInfo,
    pub(crate) lapic_id: u32,
}

impl MpCpu {
    /// Release this AP: it jumps to `goto` with its info block in RDI.
    /// Frame-private: only `smp::start_aps` calls it, once per AP.
    pub(crate) fn start(&self, goto: u64, extra: u64) {
        // SAFETY: `info` is a valid, aligned `limine_mp_info` in
        // bootloader-reclaimable memory (HHDM-mapped in Aetherion's tables and
        // never reclaimed). The AP spins on `goto_address` and reads
        // `extra_argument` only after seeing it change, so `extra` is stored
        // first and `goto` published with a release store, as Limine requires.
        unsafe {
            ptr::write_volatile(&raw mut (*self.info).extra_argument, extra);
            let goto_slot = &*(&raw const (*self.info).goto_address).cast::<core::sync::atomic::AtomicU64>();
            goto_slot.store(goto, core::sync::atomic::Ordering::Release);
        }
    }
}

/// The MP response.
pub(crate) struct Mp {
    pub(crate) bsp_lapic_id: u32,
    pub(crate) x2apic: bool,
    pub(crate) cpu_count: usize,
    cpus: *const *mut MpInfo,
}

impl Mp {
    pub(crate) fn cpus(&self) -> impl Iterator<Item = MpCpu> + '_ {
        (0..self.cpu_count).map(|i| {
            // SAFETY: `cpus` points to `cpu_count` valid pointers to info blocks.
            let info = unsafe { *self.cpus.add(i) };
            // SAFETY: each points at a valid, aligned info block.
            let lapic_id = unsafe { ptr::read_volatile(&raw const (*info).lapic_id) };
            MpCpu { info, lapic_id }
        })
    }
}

/// The bootloader's MP response, if any.
pub(crate) fn mp() -> Option<Mp> {
    let ptr = MP_REQUEST.read().response;
    // SAFETY: as in `response`.
    let r = unsafe { ptr.as_ref() }?;
    if r.cpus.is_null() {
        return None;
    }
    Some(Mp {
        bsp_lapic_id: r.bsp_lapic_id,
        x2apic: u64::from(r.flags) & LIMINE_MP_X2APIC != 0,
        cpu_count: usize::try_from(r.cpu_count).ok()?.min(crate::smp::MAX_CPUS),
        cpus: r.cpus,
    })
}

/// Resolve a response pointer. Limine places responses in
/// bootloader-reclaimable memory mapped through the HHDM, and leaves the
/// pointer null if the request was not honoured.
fn response<R>(req: &Bootloader<Request<R>>) -> Option<&'static R> {
    let ptr = req.read().response;
    // SAFETY: a non-null response pointer is set by the bootloader to a valid,
    // aligned, initialised response in memory that stays mapped and unmodified
    // until the kernel reclaims bootloader memory (which happens only after
    // `collect` has copied everything it needs).
    unsafe { ptr.as_ref() }
}

/// Copy a NUL-terminated string (bounded) from bootloader memory.
fn copy_cstr(info: &mut BootInfo, s: *const u8) {
    if s.is_null() {
        return;
    }
    for i in 0..64 {
        // SAFETY: Limine guarantees a valid NUL-terminated string; we stop at the
        // terminator and never read more than 64 bytes.
        let b = unsafe { s.add(i).read() };
        if b == 0 {
            break;
        }
        info.push_bootloader_str(&[b]);
    }
}

fn memory_kind(raw: u64) -> MemoryKind {
    match raw {
        0 => MemoryKind::Usable,
        1 => MemoryKind::Reserved,
        2 => MemoryKind::AcpiReclaimable,
        3 => MemoryKind::AcpiNvs,
        4 => MemoryKind::BadMemory,
        5 => MemoryKind::BootloaderReclaimable,
        6 => MemoryKind::KernelAndModules,
        7 => MemoryKind::Framebuffer,
        other => MemoryKind::Unknown(other),
    }
}

/// Most framebuffers (monitors) looked at.
const MAX_FRAMEBUFFERS: u64 = 8;

/// The first framebuffer Aetherion can drive (32 bpp, direct RGB, sane
/// geometry). With several monitors attached, firmware may list one in a
/// format Aetherion cannot use first: skip it rather than run headless.
fn parse_framebuffer() -> Option<Framebuffer> {
    let resp = response(&FRAMEBUFFER_REQUEST)?;
    if resp.framebuffer_count == 0 || resp.framebuffers.is_null() {
        return None;
    }
    (0..resp.framebuffer_count.min(MAX_FRAMEBUFFERS)).find_map(|i| {
        // SAFETY: `framebuffers` points to `framebuffer_count` valid pointers
        // to framebuffer descriptors, and `i < framebuffer_count`.
        let fb = unsafe { &**resp.framebuffers.add(i as usize) };
        usable_framebuffer(fb)
    })
}

fn usable_framebuffer(fb: &LimineFramebuffer) -> Option<Framebuffer> {
    let format = PixelFormat {
        red_size: fb.red_mask_size,
        red_shift: fb.red_mask_shift,
        green_size: fb.green_mask_size,
        green_shift: fb.green_mask_shift,
        blue_size: fb.blue_mask_size,
        blue_shift: fb.blue_mask_shift,
    };
    if fb.bpp != 32 || fb.memory_model != LIMINE_FRAMEBUFFER_RGB || !format.is_valid() {
        return None;
    }
    let width = usize::try_from(fb.width).ok()?;
    let height = usize::try_from(fb.height).ok()?;
    let pitch = usize::try_from(fb.pitch).ok()?;
    let base = fb.address.cast::<u32>();
    if base.is_null() || !base.is_aligned() || pitch % 4 != 0 || width == 0 || height == 0 {
        return None;
    }
    let stride = pitch / 4;
    if stride < width {
        return None;
    }
    stride.checked_mul(height)?.checked_mul(4)?;

    // SAFETY: Limine maps the framebuffer (via the HHDM) as writable memory of
    // `pitch * height` bytes for the lifetime of the kernel. We checked 32-bpp,
    // alignment, and that `stride * height` fits; the frame never creates
    // non-atomic references to this memory.
    Some(unsafe { Framebuffer::from_raw(base, width, height, stride, format) })
}

/// Longest module path read from bootloader memory.
const MAX_PATH: usize = 256;

/// Record the loaded modules whose bytes lie in KernelAndModules memory
/// ([`Module::new`] checks it against the memory map, which must already be
/// in `info`); count the rest as refused. Paths are copied: they live in
/// bootloader-reclaimable memory.
fn parse_modules(info: &mut BootInfo) {
    let Some(resp) = response(&MODULE_REQUEST) else { return };
    if resp.modules.is_null() {
        return;
    }
    for i in 0..resp.module_count {
        // SAFETY: `modules` points to `module_count` valid pointers, each to
        // a valid `limine_file`; `i < module_count`.
        let f = unsafe { &**resp.modules.add(i as usize) };
        let mut path = [0u8; MAX_PATH];
        let mut n = 0;
        if !f.path.is_null() {
            while n < MAX_PATH {
                // SAFETY: Limine guarantees a NUL-terminated path; we stop at
                // the terminator and never read more than MAX_PATH bytes.
                let b = unsafe { f.path.add(n).read() };
                if b == 0 {
                    break;
                }
                path[n] = b;
                n += 1;
            }
        }
        let pa = (f.address as u64).wrapping_sub(info.hhdm_offset);
        let module = (f.address as u64 >= info.hhdm_offset)
            .then(|| Module::new(info.memory_map(), info.hhdm_offset, pa, f.size, &path[..n]))
            .flatten();
        match module {
            Some(m) if info.module_count < MAX_MODULES => {
                info.modules[info.module_count] = m;
                info.module_count += 1;
            }
            _ => info.modules_refused += 1,
        }
    }
}

/// Where the kernel file came from (copied: the response lives in
/// bootloader-reclaimable memory).
fn parse_boot_medium() -> Option<BootMedium> {
    let resp = response(&EXECUTABLE_FILE_REQUEST)?;
    // SAFETY: a non-null `executable_file` points to a valid, initialised
    // `limine_file` in bootloader-reclaimable memory that stays mapped and
    // unmodified while `collect` runs (as for every response).
    let f = unsafe { resp.executable_file.as_ref() }?;
    Some(BootMedium {
        kind: match f.media_type {
            0 => MediaKind::Generic,
            1 => MediaKind::Optical,
            2 => MediaKind::Tftp,
            other => MediaKind::Unknown(other),
        },
        partition: f.partition_index,
        mbr_disk_id: f.mbr_disk_id,
        gpt_disk: f.gpt_disk_uuid,
        gpt_part: f.gpt_part_uuid,
        fs_uuid: f.part_uuid,
    })
}

/// Parse all Limine responses into a frame-owned [`BootInfo`] and publish it.
pub(crate) fn collect() -> Result<&'static BootInfo, &'static str> {
    // Touch the markers so they are clearly part of the request block even if a
    // future linker script stops KEEPing them.
    let _ = (REQUESTS_START_MARKER.read(), REQUESTS_END_MARKER.read(), PAGING_MODE_REQUEST.read().mode);
    let _ = MP_REQUEST.read().flags;
    let _ = MODULE_REQUEST.read().revision;
    let _ = EXECUTABLE_FILE_REQUEST.read().revision;

    if BASE_REVISION_TAG.read()[2] != 0 {
        return Err("bootloader does not support Limine base revision 3");
    }

    // Filled in place: a BootInfo is too large to build on the stack and copy.
    super::publish(|info| {
        if let Some(bl) = response(&BOOTLOADER_INFO_REQUEST) {
            copy_cstr(info, bl.name);
            info.push_bootloader_str(b" ");
            copy_cstr(info, bl.version);
        }

        info.hhdm_offset = response(&HHDM_REQUEST).ok_or("no HHDM response")?.offset;

        let mm = response(&MEMMAP_REQUEST).ok_or("no memory map response")?;
        if mm.entries.is_null() {
            return Err("memory map response has no entries");
        }
        let count = usize::try_from(mm.entry_count).map_err(|_| "memory map too large")?;
        info.regions_truncated = count > MAX_MEMORY_REGIONS;
        info.region_count = count.min(MAX_MEMORY_REGIONS);
        for i in 0..info.region_count {
            // SAFETY: `entries` points to `entry_count` valid pointers, each to a
            // valid entry; `i < entry_count`.
            let e = unsafe { &**mm.entries.add(i) };
            info.regions[i] = MemoryRegion { base: e.base, len: e.length, kind: memory_kind(e.kind) };
        }

        info.framebuffer = parse_framebuffer();
        parse_modules(info);
        info.boot_medium = parse_boot_medium();
        Ok(())
    })
}
