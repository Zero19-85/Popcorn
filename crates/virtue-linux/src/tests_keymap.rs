//! The console's keymap for keys that type no character and Alt+key
//! ([`crate::keymap`], issue #34).

use super::*;
use crate::keymap::{OutScan, TtyKey, key, sequence, typed};

#[test]
fn keys_type_linux_console_sequences() {
    assert_eq!(sequence(key::UP, false), Some(&b"\x1b[A"[..]));
    assert_eq!(sequence(key::LEFT, false), Some(&b"\x1b[D"[..]));
    assert_eq!(sequence(key::UP, true), Some(&b"\x1bOA"[..]), "cursor-key mode");
    assert_eq!(sequence(key::RIGHT, true), Some(&b"\x1bOC"[..]));
    assert_eq!(sequence(key::HOME, true), Some(&b"\x1b[1~"[..]), "only the arrows change");
    assert_eq!(sequence(key::END, false), Some(&b"\x1b[4~"[..]));
    assert_eq!(sequence(key::INSERT, false), Some(&b"\x1b[2~"[..]));
    assert_eq!(sequence(key::DELETE, false), Some(&b"\x1b[3~"[..]));
    assert_eq!(sequence(key::PAGEUP, false), Some(&b"\x1b[5~"[..]));
    assert_eq!(sequence(key::PAGEDOWN, false), Some(&b"\x1b[6~"[..]));
    let f: Vec<&[u8]> = (key::F1..=key::F10).chain([key::F11, key::F12]).map(|k| sequence(k, false).unwrap()).collect();
    assert_eq!(
        f,
        [
            &b"\x1b[[A"[..],
            b"\x1b[[B",
            b"\x1b[[C",
            b"\x1b[[D",
            b"\x1b[[E",
            b"\x1b[17~",
            b"\x1b[18~",
            b"\x1b[19~",
            b"\x1b[20~",
            b"\x1b[21~",
            b"\x1b[23~",
            b"\x1b[24~"
        ]
    );
    assert_eq!(sequence(30, false), None, "a character key (KEY_A)");
    assert_eq!(sequence(183, false), None, "F13");
    // Alt+key: ESC first.
    let keys = [TtyKey::Text { byte: b'x', alt: true }, TtyKey::Text { byte: b'y', alt: false }, TtyKey::Key(1)];
    assert_eq!(typed(&keys, false), b"\x1bxy", "Esc's own code types nothing here");
}

#[test]
fn cursor_key_mode_follows_the_console_output() {
    let mut s = OutScan::default();
    s.feed(b"\x1b[?1h");
    assert!(s.app_cursor);
    s.feed(b"\x1b[?1l");
    assert!(!s.app_cursor);
    // Split across writes, among other private modes.
    s.feed(b"text \x1b[");
    s.feed(b"?25;1");
    assert!(!s.app_cursor);
    s.feed(b"h more");
    assert!(s.app_cursor);
    // Another mode leaves it alone; colours and cursor moves too.
    s.feed(b"\x1b[?12l\x1b[31m\x1b[10;1H\x1b[?1049h");
    assert!(s.app_cursor);
    // `ESC [ 1 h` (no `?`) is insert mode, not DECCKM.
    s.feed(b"\x1b[?1l\x1b[1h");
    assert!(!s.app_cursor);
    s.feed(b"\x1b[?1h\x1bc");
    assert!(!s.app_cursor, "a full reset");
}

#[test]
fn the_console_terminal_reads_key_sequences_raw_and_in_a_line() {
    let mut w = world();
    let pid = w.start("/bin/prog", &["prog"], rw());
    let buf = w.scratch(pid, 4096);
    w.l.attach_tty();
    // Canonical: inside the line, ESC echoed as ^[.
    w.h.console.clear();
    w.l.tty_keys(
        &mut w.h,
        &[TtyKey::Text { byte: b'a', alt: false }, TtyKey::Key(key::UP), TtyKey::Text { byte: b'\n', alt: false }],
    );
    w.pump();
    assert_eq!(w.call(pid, nr::READ, &[0, buf, 64]), 5);
    assert_eq!(w.peek(pid, buf, 5), b"a\x1b[A\n");
    assert_eq!(w.h.console, b"a^[[A\n");
    // Raw: the bytes at once.
    let t = w.scratch(pid, 4096);
    assert_eq!(w.call(pid, nr::IOCTL, &[0, 0x5401, t]), 0);
    let mut tio = w.peek(pid, t, 36);
    let lflag = u32::from_le_bytes(tio[12..16].try_into().unwrap()) & !0x2 & !0x8;
    tio[12..16].copy_from_slice(&lflag.to_le_bytes());
    w.poke(pid, t, &tio);
    assert_eq!(w.call(pid, nr::IOCTL, &[0, 0x5402, t]), 0);
    w.l.tty_keys(&mut w.h, &[TtyKey::Key(key::UP)]);
    assert_eq!(w.call(pid, nr::READ, &[0, buf, 64]), 3);
    assert_eq!(w.peek(pid, buf, 3), b"\x1b[A");
    w.l.tty_keys(&mut w.h, &[TtyKey::Key(key::DELETE)]);
    assert_eq!(w.call(pid, nr::READ, &[0, buf, 64]), 4);
    assert_eq!(w.peek(pid, buf, 4), b"\x1b[3~");
    // The program asks for cursor-key mode on the console.
    assert_eq!(w.write_str(pid, 1, b"\x1b[?1h"), 5);
    assert!(w.l.console_app_cursor());
    w.l.tty_keys(&mut w.h, &[TtyKey::Key(key::UP), TtyKey::Text { byte: b'q', alt: true }]);
    assert_eq!(w.call(pid, nr::READ, &[0, buf, 64]), 5);
    assert_eq!(w.peek(pid, buf, 5), b"\x1bOA\x1bq");
    assert_eq!(w.write_str(pid, 1, b"\x1b[?1l"), 5);
    w.l.tty_keys(&mut w.h, &[TtyKey::Key(key::F12)]);
    assert_eq!(w.call(pid, nr::READ, &[0, buf, 64]), 5);
    assert_eq!(w.peek(pid, buf, 5), b"\x1b[24~");
    w.exit(pid, 0);
    w.l.reap(pid);
    w.assert_no_leaks();
}
