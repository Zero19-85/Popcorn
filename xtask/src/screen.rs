//! QMP helpers for the self-tests: a `screendump` of a display device while
//! the guest holds its picture (GPU self-tests) and the pixel check of the
//! resulting PPM against the pattern `lxtest drm` draws; keyboard and mouse
//! input injected when the xHCI self-test is ready for it.

use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

/// What the guest program prints once its picture is on the scanout:
/// `lxtest-drm: ready <W>x<H> ...`.
pub const READY: &str = "lxtest-drm: ready ";

/// The picture `lxtest drm` draws (XRGB8888; keep in step with
/// `user/linux-test/src/drm.rs`), as (r, g, b).
pub fn pattern(x: u32, y: u32, w: u32, h: u32) -> [u8; 3] {
    let r = x * 255 / (w - 1).max(1);
    let g = y * 255 / (h - 1).max(1);
    let b = if (x / 40 + y / 40) % 2 == 0 { 0x30 } else { 0xd0 };
    [r as u8, g as u8, b]
}

/// `(W, H)` from the ready line in `log`.
pub fn ready_size(log: &str) -> Option<(u32, u32)> {
    let rest = log.split(READY).nth(1)?;
    let (w, rest) = rest.split_once('x')?;
    let h: String = rest.chars().take_while(char::is_ascii_digit).collect();
    Some((w.trim().parse().ok()?, h.parse().ok()?))
}

/// One QMP command; skips events until its answer.
fn command(stream: &mut UnixStream, reader: &mut impl BufRead, json: &str) -> Result<String, String> {
    stream.write_all(json.as_bytes()).and_then(|()| stream.write_all(b"\n")).map_err(|e| format!("qmp write: {e}"))?;
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).map_err(|e| format!("qmp read: {e}"))? == 0 {
            return Err("qmp: connection closed".into());
        }
        if line.contains("\"return\"") {
            return Ok(line);
        }
        if line.contains("\"error\"") {
            return Err(format!("qmp: {}", line.trim()));
        }
    }
}

/// What a self-test prints when it waits for input: the xHCI self-test
/// (`selftest: xhci ready for input, run N`) and `lxtest desktop`
/// (`lxtest-desktop: ready for input, run (evdev + tty)`). Each line gets
/// one injection.
pub const HID_READY: &str = "ready for input, run";

/// What a self-test prints when it waits for Ctrl+C then Ctrl+D (the xHCI
/// self-test and `lxtest desktop`). Each line gets one [`inject_ctrl`].
pub const CTRL_READY: &str = "ready for control keys";

/// What the xHCI self-test prints when it waits for Left Meta + Left Shift +
/// a function key past F12 (the shape of the "Copilot" key's chord). Each
/// line gets one [`inject_fkeys`].
pub const FKEY_READY: &str = "ready for function keys";

/// What `lxtest desktop` prints when it waits for keys that type no
/// character: each line gets one [`inject_cursor`].
pub const CURSOR_READY: &str = "ready for cursor keys";

/// What the hub self-test prints when the keyboard behind the hub should
/// leave: each line gets one [`unplug`] of [`HUB_KEYBOARD`].
pub const UNPLUG_READY: &str = "ready for unplug";

/// What the hub self-test prints when the keyboard should come back on the
/// same hub port: each line gets one [`replug`] of [`HUB_KEYBOARD`].
pub const REPLUG_READY: &str = "ready for replug";

/// The hub self-test's keyboard: (QEMU id, driver, bus, port), port 1 of
/// the hub on root port 1.
pub const HUB_KEYBOARD: (&str, &str, &str, &str) = ("kbd0", "usb-kbd", "xhci.0", "1.1");

fn connect(socket: &Path) -> Result<(UnixStream, BufReader<UnixStream>), String> {
    let mut stream = UnixStream::connect(socket).map_err(|e| format!("qmp connect {}: {e}", socket.display()))?;
    stream.set_read_timeout(Some(Duration::from_secs(20))).map_err(|e| e.to_string())?;
    let mut reader = BufReader::new(stream.try_clone().map_err(|e| e.to_string())?);
    let mut greeting = String::new();
    reader.read_line(&mut greeting).map_err(|e| format!("qmp greeting: {e}"))?;
    if !greeting.contains("QMP") {
        return Err(format!("qmp: unexpected greeting {greeting:?}"));
    }
    command(&mut stream, &mut reader, r#"{"execute":"qmp_capabilities"}"#)?;
    Ok((stream, reader))
}

/// Move the guest's USB mouse by (+20, -10) and click it, then type `hi!`
/// and Enter on its USB keyboard (what `usbtest.rs` waits for).
pub fn inject_input(socket: &Path) -> Result<(), String> {
    let (mut stream, mut reader) = connect(socket)?;
    let pause = || std::thread::sleep(Duration::from_millis(150));
    let mut send = |events: &str| {
        command(
            &mut stream,
            &mut reader,
            &format!(r#"{{"execute":"input-send-event","arguments":{{"events":[{events}]}}}}"#),
        )
    };
    send(r#"{"type":"rel","data":{"axis":"x","value":20}},{"type":"rel","data":{"axis":"y","value":-10}}"#)?;
    pause();
    send(r#"{"type":"btn","data":{"down":true,"button":"left"}}"#)?;
    pause();
    send(r#"{"type":"btn","data":{"down":false,"button":"left"}}"#)?;
    pause();
    for keys in [&["h"][..], &["i"], &["shift", "1"], &["ret"]] {
        let list: Vec<String> = keys.iter().map(|k| format!(r#"{{"type":"qcode","data":"{k}"}}"#)).collect();
        let req = format!(r#"{{"execute":"send-key","arguments":{{"keys":[{}],"hold-time":60}}}}"#, list.join(","));
        command(&mut stream, &mut reader, &req)?;
        pause();
    }
    Ok(())
}

/// Press Up, Delete, F1, Home, Alt+x and Enter on the guest's USB keyboard.
pub fn inject_cursor(socket: &Path) -> Result<(), String> {
    let (mut stream, mut reader) = connect(socket)?;
    for keys in [&["up"][..], &["delete"], &["f1"], &["home"], &["alt", "x"], &["ret"]] {
        let list: Vec<String> = keys.iter().map(|k| format!(r#"{{"type":"qcode","data":"{k}"}}"#)).collect();
        let req = format!(r#"{{"execute":"send-key","arguments":{{"keys":[{}],"hold-time":60}}}}"#, list.join(","));
        command(&mut stream, &mut reader, &req)?;
        std::thread::sleep(Duration::from_millis(150));
    }
    Ok(())
}

/// Press Ctrl+C, then Ctrl+D, on the guest's USB keyboard.
pub fn inject_ctrl(socket: &Path) -> Result<(), String> {
    let (mut stream, mut reader) = connect(socket)?;
    for key in ["c", "d"] {
        let req = format!(
            r#"{{"execute":"send-key","arguments":{{"keys":[{{"type":"qcode","data":"ctrl"}},{{"type":"qcode","data":"{key}"}}],"hold-time":60}}}}"#
        );
        command(&mut stream, &mut reader, &req)?;
        std::thread::sleep(Duration::from_millis(150));
    }
    Ok(())
}

/// Press Left Meta + Left Shift + qcode `f13` together on the guest's USB
/// keyboard. QEMU 10.2's usb-kbd cannot send F23 (usage 0x72) at all, and it
/// sends `f13` as usage 0x6c (F17): the guest accepts any of F13..F24, so
/// the check holds whether or not QEMU's table is fixed.
pub fn inject_fkeys(socket: &Path) -> Result<(), String> {
    let (mut stream, mut reader) = connect(socket)?;
    let keys = ["meta_l", "shift", "f13"].map(|k| format!(r#"{{"type":"qcode","data":"{k}"}}"#)).join(",");
    command(
        &mut stream,
        &mut reader,
        &format!(r#"{{"execute":"send-key","arguments":{{"keys":[{keys}],"hold-time":60}}}}"#),
    )?;
    std::thread::sleep(Duration::from_millis(150));
    Ok(())
}

/// Remove device `id` (`device_del`; a USB device leaves at once).
pub fn unplug(socket: &Path, id: &str) -> Result<(), String> {
    let (mut stream, mut reader) = connect(socket)?;
    command(&mut stream, &mut reader, &format!(r#"{{"execute":"device_del","arguments":{{"id":"{id}"}}}}"#))?;
    Ok(())
}

/// Add a USB device `driver` as `id` on `port` of `bus` (`device_add`).
pub fn replug(socket: &Path, (id, driver, bus, port): (&str, &str, &str, &str)) -> Result<(), String> {
    let (mut stream, mut reader) = connect(socket)?;
    command(
        &mut stream,
        &mut reader,
        &format!(
            r#"{{"execute":"device_add","arguments":{{"driver":"{driver}","bus":"{bus}","port":"{port}","id":"{id}"}}}}"#
        ),
    )?;
    Ok(())
}

/// Screendump display device `device` into `out` (PPM) over the QMP socket.
pub fn screendump(socket: &Path, device: &str, out: &Path) -> Result<(), String> {
    let (mut stream, mut reader) = connect(socket)?;
    let _ = std::fs::remove_file(out);
    let req =
        format!(r#"{{"execute":"screendump","arguments":{{"filename":"{}","device":"{}"}}}}"#, out.display(), device);
    command(&mut stream, &mut reader, &req)?;
    Ok(())
}

/// Check a binary PPM (P6, maxval 255) against [`pattern`] at `(w, h)`.
/// Returns a one-line summary.
pub fn verify(ppm: &[u8], w: u32, h: u32) -> Result<String, String> {
    // Header: "P6" ws width ws height ws maxval single-ws.
    let mut fields = Vec::new();
    let mut i = 0;
    while fields.len() < 4 {
        while i < ppm.len() && ppm[i].is_ascii_whitespace() {
            i += 1;
        }
        if i < ppm.len() && ppm[i] == b'#' {
            while i < ppm.len() && ppm[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        let start = i;
        while i < ppm.len() && !ppm[i].is_ascii_whitespace() {
            i += 1;
        }
        if start == i {
            return Err("ppm: truncated header".into());
        }
        fields.push(String::from_utf8_lossy(&ppm[start..i]).into_owned());
    }
    i += 1;
    if fields[0] != "P6" || fields[3] != "255" {
        return Err(format!("ppm: not an 8-bit P6 image: {fields:?}"));
    }
    let (pw, ph): (u32, u32) =
        (fields[1].parse().map_err(|_| "ppm: width")?, fields[2].parse().map_err(|_| "ppm: height")?);
    if (pw, ph) != (w, h) {
        return Err(format!("screenshot is {pw}x{ph}, the guest showed {w}x{h}"));
    }
    let data = &ppm[i..];
    if data.len() < (w * h * 3) as usize {
        return Err(format!("ppm: {} bytes of pixels, expected {}", data.len(), w * h * 3));
    }
    let mut bad = 0u64;
    let mut first = None;
    for y in 0..h {
        for x in 0..w {
            let o = ((y * w + x) * 3) as usize;
            let want = pattern(x, y, w, h);
            if data[o..o + 3] != want {
                bad += 1;
                first.get_or_insert((x, y, [data[o], data[o + 1], data[o + 2]], want));
            }
        }
    }
    if let Some((x, y, got, want)) = first {
        return Err(format!("{bad} of {} pixels differ; first at ({x}, {y}): got {got:?}, want {want:?}", w * h));
    }
    Ok(format!("{w}x{h} screenshot of gpu0 matches the pattern pixel for pixel"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ready_line_and_ppm_check() {
        assert_eq!(ready_size("x\nlxtest-drm: ready 1280x800 fb 7\n"), Some((1280, 800)));
        assert_eq!(ready_size("nothing"), None);
        let (w, h) = (90, 50);
        let mut ppm = format!("P6\n# c\n{w} {h}\n255\n").into_bytes();
        for y in 0..h {
            for x in 0..w {
                ppm.extend(pattern(x, y, w, h));
            }
        }
        assert!(verify(&ppm, w, h).is_ok());
        assert!(verify(&ppm, w + 1, h).is_err());
        let n = ppm.len();
        ppm[n - 1] ^= 1;
        assert!(verify(&ppm, w, h).unwrap_err().starts_with("1 of 4500 pixels differ"));
    }
}
