//! `lxtest game MS`: a stand-in for a foreground game. It takes the DRM
//! master, claims three full-screen dumb buffers (triple buffering: the
//! VRAM a game holds), shows one, and renders frames for `MS` milliseconds
//! on two threads (a render thread drawing and flushing a band of the back
//! buffer per frame, a logic thread doing per-frame work), then reports its
//! frame pacing and tears everything down.
//!
//! What the kernel does about it (KV caches leaving VRAM, gaming cores) is
//! checked kernel-side; this program only has to behave like a game.

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::os::fd::{AsFd, BorrowedFd};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use drm::buffer::DrmFourcc;
use drm::control::{ClipRect, Device as _, connector};

struct Card(File);

impl AsFd for Card {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.0.as_fd()
    }
}

impl drm::Device for Card {}
impl drm::control::Device for Card {}

macro_rules! step {
    ($what:expr, $e:expr) => {
        match $e {
            Ok(v) => v,
            Err(e) => {
                eprintln!("game: {} failed: {}", $what, e);
                return 1;
            }
        }
    };
}

/// Band height drawn and flushed per frame.
const BAND: u32 = 16;

pub fn run(args: &[String]) -> i32 {
    let ms = args.first().and_then(|s| s.parse().ok()).unwrap_or(500u64);
    let file = step!("open /dev/dri/card0", OpenOptions::new().read(true).write(true).open("/dev/dri/card0"));
    let card = Arc::new(Card(file));
    let res = step!("MODE_GETRESOURCES", card.resource_handles());
    let Some(con) = res
        .connectors()
        .iter()
        .filter_map(|&c| card.get_connector(c, false).ok())
        .find(|c| c.state() == connector::State::Connected && !c.modes().is_empty())
    else {
        eprintln!("game: no connected connector");
        return 1;
    };
    let mode = con.modes()[0];
    let (w, h) = mode.size();
    let (w, h) = (u32::from(w), u32::from(h));
    let Some(crtc) = res.crtcs().first().copied() else {
        eprintln!("game: no crtc");
        return 1;
    };
    // Triple buffering: the game's VRAM claim.
    let mut bufs = Vec::new();
    for _ in 0..3 {
        bufs.push(step!("MODE_CREATE_DUMB", card.create_dumb_buffer((w, h), DrmFourcc::Xrgb8888, 32)));
    }
    let claimed: u64 = bufs.iter().map(|b| u64::from(drm::buffer::Buffer::pitch(b)) * u64::from(h)).sum();
    let mut fbs = Vec::new();
    for b in &bufs {
        fbs.push(step!("MODE_ADDFB", card.add_framebuffer(b, 24, 32)));
    }
    step!("MODE_SETCRTC", card.set_crtc(crtc, Some(fbs[0]), (0, 0), &[con.handle()], Some(mode)));
    println!(
        "game: master, {} KiB of buffers claimed ({}x{} x3), rendering {} ms on 2 threads",
        claimed / 1024,
        w,
        h,
        ms
    );
    let _ = std::io::stdout().flush();

    let stop = Arc::new(AtomicBool::new(false));
    let logic_ticks = Arc::new(AtomicU64::new(0));
    let logic = {
        let (stop, ticks) = (stop.clone(), logic_ticks.clone());
        thread::spawn(move || {
            // Per-frame game logic: a little arithmetic, then wait for the next tick.
            let mut x = 0x9E37_79B9_7F4A_7C15u64;
            while !stop.load(Ordering::Relaxed) {
                for _ in 0..2000 {
                    x ^= x << 13;
                    x ^= x >> 7;
                    x ^= x << 17;
                }
                ticks.fetch_add(1, Ordering::Relaxed);
                thread::sleep(Duration::from_millis(2));
            }
            x
        })
    };
    let render = {
        let (card, stop) = (card.clone(), stop.clone());
        let mut bufs = bufs;
        let fb0 = fbs[0];
        thread::spawn(move || -> Result<(u64, u64, Vec<drm::control::dumbbuffer::DumbBuffer>), String> {
            let mut frames = 0u64;
            let mut worst = 0u64;
            let mut last = Instant::now();
            let mut map = card.map_dumb_buffer(&mut bufs[0]).map_err(|e| format!("map: {e}"))?;
            let pitch = w * 4;
            while !stop.load(Ordering::Relaxed) {
                let y0 = (frames as u32 * BAND) % (h - BAND);
                let px = map.as_mut();
                for y in y0..y0 + BAND {
                    let row = &mut px[(y * pitch) as usize..(y * pitch + w * 4) as usize];
                    for (x, p) in row.as_chunks_mut::<4>().0.iter_mut().enumerate() {
                        p.copy_from_slice(&((x as u32 ^ frames as u32) & 0xff | 0x0040_0000).to_le_bytes());
                    }
                }
                card.dirty_framebuffer(fb0, &[ClipRect::new(0, y0 as u16, w as u16, (y0 + BAND) as u16)])
                    .map_err(|e| format!("dirtyfb: {e}"))?;
                frames += 1;
                let now = Instant::now();
                worst = worst.max(now.duration_since(last).as_micros() as u64);
                last = now;
            }
            drop(map);
            Ok((frames, worst, bufs))
        })
    };
    thread::sleep(Duration::from_millis(ms));
    stop.store(true, Ordering::Relaxed);
    let _ = logic.join();
    let (frames, worst, bufs) = match render.join() {
        Ok(Ok(v)) => v,
        Ok(Err(e)) => {
            eprintln!("game: render thread: {e}");
            return 1;
        }
        Err(_) => {
            eprintln!("game: render thread panicked");
            return 1;
        }
    };
    if frames == 0 {
        eprintln!("game: no frame rendered");
        return 1;
    }
    println!(
        "game: {} frames in {} ms ({} fps), worst frame gap {} us, {} logic ticks",
        frames,
        ms,
        frames * 1000 / ms.max(1),
        worst,
        logic_ticks.load(Ordering::Relaxed)
    );
    step!("MODE_SETCRTC(off)", card.set_crtc(crtc, None, (0, 0), &[], None));
    for fb in fbs {
        step!("MODE_RMFB", card.destroy_framebuffer(fb));
    }
    for b in bufs {
        step!("MODE_DESTROY_DUMB", card.destroy_dumb_buffer(b));
    }
    println!("game: torn down");
    0
}
