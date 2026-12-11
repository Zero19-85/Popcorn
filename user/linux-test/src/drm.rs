//! `lxtest drm`: an ordinary KMS client over Smithay's safe `drm` bindings
//! (the same calls a compositor's dumb-buffer path makes).

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::fd::{AsFd, BorrowedFd};
use std::thread;
use std::time::Duration;

use drm::Device as _;
use drm::buffer::{Buffer as _, DrmFourcc};
use drm::control::{ClipRect, Device as _, connector};

/// An open DRM node.
struct Card(File);

impl AsFd for Card {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.0.as_fd()
    }
}

impl drm::Device for Card {}
impl drm::control::Device for Card {}

/// The test picture, as XRGB8888: red rises left to right, green top to
/// bottom, blue is a 40-pixel checkerboard. `xtask` checks the screenshot
/// against the same formula.
pub fn pattern(x: u32, y: u32, w: u32, h: u32) -> u32 {
    let r = x * 255 / (w - 1).max(1);
    let g = y * 255 / (h - 1).max(1);
    let b = if (x / 40 + y / 40) % 2 == 0 { 0x30 } else { 0xd0 };
    (r << 16) | (g << 8) | b
}

macro_rules! step {
    ($what:expr, $e:expr) => {
        match $e {
            Ok(v) => v,
            Err(e) => {
                eprintln!("drm: {} failed: {}", $what, e);
                return 1;
            }
        }
    };
}

pub fn run(args: &[String]) -> i32 {
    let hold = args.first().and_then(|s| s.parse().ok()).unwrap_or(0u64);
    let file = step!("open /dev/dri/card0", OpenOptions::new().read(true).write(true).open("/dev/dri/card0"));
    let card = Card(file);

    let driver = step!("DRM_IOCTL_VERSION", card.get_driver());
    let dumb = step!("GET_CAP(DUMB_BUFFER)", card.get_driver_capability(drm::DriverCapability::DumbBuffer));
    if dumb != 1 {
        eprintln!("drm: no dumb buffers");
        return 1;
    }
    let res = step!("MODE_GETRESOURCES", card.resource_handles());
    println!(
        "drm: driver {} ({}); {} crtc(s), {} connector(s), {} encoder(s)",
        driver.name().to_string_lossy(),
        driver.description().to_string_lossy(),
        res.crtcs().len(),
        res.connectors().len(),
        res.encoders().len()
    );
    let Some(con) = res
        .connectors()
        .iter()
        .filter_map(|&c| card.get_connector(c, false).ok())
        .find(|c| c.state() == connector::State::Connected && !c.modes().is_empty())
    else {
        eprintln!("drm: no connected connector with modes");
        return 1;
    };
    let mode = con.modes()[0];
    let (w, h) = mode.size();
    let (w, h) = (u32::from(w), u32::from(h));
    let enc = step!("MODE_GETENCODER", card.get_encoder(con.current_encoder().unwrap_or(con.encoders()[0])));
    let Some(crtc) = enc.crtc().or_else(|| res.crtcs().first().copied()) else {
        eprintln!("drm: no crtc");
        return 1;
    };
    println!(
        "drm: connector {:?} connected, {} mode(s), preferred {}x{}@{}",
        con.handle(),
        con.modes().len(),
        w,
        h,
        mode.vrefresh()
    );

    // The render node has no mode setting.
    let render = step!("open /dev/dri/renderD128", File::open("/dev/dri/renderD128"));
    match Card(render).resource_handles() {
        Err(e) if e.raw_os_error() == Some(13) => println!("drm: renderD128 MODE_GETRESOURCES -> EACCES"),
        other => {
            eprintln!("drm: render node allowed mode setting: {:?}", other.map(|_| ()));
            return 1;
        }
    }

    let mut db = step!("MODE_CREATE_DUMB", card.create_dumb_buffer((w, h), DrmFourcc::Xrgb8888, 32));
    let pitch = db.pitch();
    {
        let mut map = step!("MODE_MAP_DUMB + mmap", card.map_dumb_buffer(&mut db));
        // The mapping is shared, read-write and never executable.
        let maps = step!("read /proc/self/maps", fs::read_to_string("/proc/self/maps"));
        let Some(line) = maps.lines().find(|l| l.contains("/dev/dri/card0")) else {
            eprintln!("drm: mapping not in /proc/self/maps");
            return 1;
        };
        if !line.contains(" rw-s ") {
            eprintln!("drm: dumb buffer mapped as {line}");
            return 1;
        }
        let px = map.as_mut();
        for y in 0..h {
            let row = &mut px[(y * pitch) as usize..(y * pitch + w * 4) as usize];
            for (x, p) in row.as_chunks_mut::<4>().0.iter_mut().enumerate() {
                p.copy_from_slice(&pattern(x as u32, y, w, h).to_le_bytes());
            }
        }
        let ok = (0..h).step_by(97).all(|y| {
            (0..w).step_by(89).all(|x| {
                let o = (y * pitch + x * 4) as usize;
                u32::from_le_bytes(px[o..o + 4].try_into().unwrap()) == pattern(x, y, w, h)
            })
        });
        if !ok {
            eprintln!("drm: dumb buffer did not keep what was drawn");
            return 1;
        }
        println!("drm: dumb buffer {}x{} pitch {} ({} KiB) mapped rw-s, pattern drawn", w, h, pitch, map.len() / 1024);
    }

    let fb = step!("MODE_ADDFB", card.add_framebuffer(&db, 24, 32));
    step!("MODE_SETCRTC", card.set_crtc(crtc, Some(fb), (0, 0), &[con.handle()], Some(mode)));
    step!("MODE_DIRTYFB", card.dirty_framebuffer(fb, &[ClipRect::new(0, 0, w as u16, h as u16)]));
    let shown = step!("MODE_GETCRTC", card.get_crtc(crtc));
    if shown.framebuffer() != Some(fb) || shown.mode().map(|m| m.size()) != Some(mode.size()) {
        eprintln!("drm: crtc does not show the framebuffer");
        return 1;
    }
    println!("lxtest-drm: ready {}x{} fb {:?} on crtc {:?}", w, h, fb, crtc);
    let _ = std::io::stdout().flush();
    if hold > 0 {
        thread::sleep(Duration::from_millis(hold));
    }

    step!("MODE_SETCRTC(off)", card.set_crtc(crtc, None, (0, 0), &[], None));
    step!("MODE_RMFB", card.destroy_framebuffer(fb));
    step!("MODE_DESTROY_DUMB", card.destroy_dumb_buffer(db));
    drop(card);
    println!("drm: torn down: crtc off, framebuffer removed, dumb buffer destroyed, card closed");
    0
}
