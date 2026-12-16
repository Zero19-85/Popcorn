//! `lxtest desktop`: what a desktop session needs from the personality, from
//! Ring 3, through the ordinary Linux ABI (rustix's safe wrappers and Smithay's
//! `drm` bindings, so this file stays `forbid(unsafe_code)`):
//!
//! * `pie`: a dynamic PIE whose `PT_INTERP` names a separate interpreter
//!   (`/bin/pie` + `/lib/ld-aetherion-x86_64.so.1`, hand-assembled by xtask).
//! * `unix`: an `AF_UNIX` socketpair to a child process, `SCM_RIGHTS` passing a
//!   sealed memfd and a pipe's write end; named stream and datagram sockets;
//!   epoll readiness on them.
//! * `rename`: `rename` of files, directories and open files,
//!   `renameat2(RENAME_NOREPLACE / RENAME_EXCHANGE)`.
//! * `drm`: on `/dev/dri/card0` (the GOP simpledrm fallback here), two dumb
//!   buffers, `PAGE_FLIP` with an event read from the card once epoll says it
//!   is readable, `WAIT_VBLANK` blocking and as an event.
//! * `input`: `/dev/input/event0` / `event1` (`input_event` records, epoll,
//!   `EVIOCGNAME` is host-tested) and the terminal: after the ready line the
//!   harness types `hi!` + Enter and moves / clicks the mouse over QMP; the
//!   keys must arrive as evdev events *and* as one canonical line on stdin.
//! * `pty`: `lxtest sh` in its own session on a pseudo-terminal
//!   (`/dev/ptmx` + `/dev/pts/N`, attached with `setsid` + `TIOCSCTTY`):
//!   `echo hi` typed into the master comes back as the echo and the output
//!   (`\r\n` line ends), `^D` ends the shell; `^C` ends a sleeping session
//!   leader and the child it forked (its foreground process group) on a
//!   second pair with `SIGINT`; both pairs are gone afterwards
//!   and the master reads `EIO` once its slave side has closed.
//!
//! `lxtest hub [RUN]` runs `input` and `ctrl` alone, for the hub self-test:
//! the keyboard and the mouse sit behind a USB hub there.

use std::fs::{self, File, OpenOptions};
use std::io::{IoSlice, IoSliceMut, Read, Write};
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::fs::FileExt;
use std::os::unix::net::{UnixDatagram, UnixListener, UnixStream};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use drm::buffer::DrmFourcc;
use drm::control::{Device as _, Event, PageFlipFlags, connector};
use drm::{Device as _, VblankWaitFlags, VblankWaitTarget};
use rustix::event::epoll;
use rustix::fs::{MemfdFlags, RenameFlags, SealFlags};
use rustix::net::{
    RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, SendAncillaryBuffer, SendAncillaryMessage, SendFlags,
};

type Outcome = Result<String, String>;
/// A named test.
type Test = (&'static str, fn() -> Outcome);

macro_rules! check {
    ($cond:expr, $($fmt:tt)+) => {
        if !$cond {
            return Err(format!($($fmt)+));
        }
    };
}

fn io<T, E: std::fmt::Display>(what: &str, r: Result<T, E>) -> Result<T, String> {
    r.map_err(|e| format!("{what}: {e}"))
}

/// `lxtest desktop [RUN]`.
pub fn run(args: &[String]) -> i32 {
    let tests: &[Test] = &[
        ("pie", t_pie),
        ("unix", t_unix),
        ("rename", t_rename),
        ("drm", t_drm),
        ("winsize", t_winsize),
        ("input", t_input),
        ("ctrl", t_ctrl),
        ("keys", t_keys),
        ("pty", t_pty),
    ];
    run_tests("desktop", args, tests)
}

/// `lxtest hub [RUN]`: evdev + the terminal from a keyboard and a mouse
/// behind a USB hub (the hub self-test).
pub fn hub(args: &[String]) -> i32 {
    let tests: &[Test] = &[("input", || input_as("lxtest-hub")), ("ctrl", || ctrl_as("lxtest-hub"))];
    run_tests("hub", args, tests)
}

/// Run `tests`, one `SUITE: NAME ok|FAILED` line each, then the verdict.
fn run_tests(suite: &str, args: &[String], tests: &[Test]) -> i32 {
    let run = args.first().map_or("1", String::as_str);
    let mut failed = 0;
    for (name, t) in tests {
        let start = Instant::now();
        match t() {
            Ok(detail) => println!("{suite}: {name:<7} ok   {detail} [{} ms]", start.elapsed().as_millis()),
            Err(e) => {
                failed += 1;
                println!("{suite}: {name:<7} FAILED: {e}");
            }
        }
    }
    if failed == 0 {
        println!("{suite}: run {run}: all {} tests passed", tests.len());
        0
    } else {
        println!("{suite}: run {run}: {failed} of {} tests FAILED", tests.len());
        1
    }
}

/// One epoll wait for `fd` to be readable (true) or the timeout.
fn readable(fd: BorrowedFd<'_>, ms: u64) -> Result<bool, String> {
    let ep = io("epoll_create1", epoll::create(epoll::CreateFlags::CLOEXEC))?;
    io("epoll_ctl(ADD)", epoll::add(&ep, fd, epoll::EventData::new_u64(7), epoll::EventFlags::IN))?;
    let mut events = Vec::with_capacity(4);
    let timeout = rustix::event::Timespec { tv_sec: (ms / 1000) as i64, tv_nsec: ((ms % 1000) * 1_000_000) as i64 };
    let n = io("epoll_wait", epoll::wait(&ep, rustix::buffer::spare_capacity(&mut events), Some(&timeout)))?;
    Ok(n > 0
        && events.iter().any(|e| {
            let (data, flags) = (e.data, e.flags); // copies: the record is packed
            data.u64() == 7 && flags.contains(epoll::EventFlags::IN)
        }))
}

// ---- dynamic PIE -----------------------------------------------------------------

fn t_pie() -> Outcome {
    let out = io("spawn /bin/pie", Command::new("/bin/pie").arg("from-lxtest").output())?;
    let text = String::from_utf8_lossy(&out.stdout);
    check!(out.status.code() == Some(0), "/bin/pie exit {:?}: {text}", out.status);
    check!(text.contains("ld-aetherion: auxv ok"), "the interpreter did not run first: {text:?}");
    check!(text.contains("pie: hello from a dynamic PIE"), "the program did not run: {text:?}");
    let first = text.lines().next().unwrap_or("");
    check!(first.starts_with("ld-aetherion:"), "the program ran before its interpreter: {text:?}");
    Ok(format!("{first} -> {}", text.lines().nth(1).unwrap_or("")))
}

// ---- AF_UNIX -------------------------------------------------------------------------

/// `lxtest unix-peer`: stdin is one end of a socketpair. Receive a sealed
/// memfd, a pipe's write end and one end of another socketpair with
/// `SCM_RIGHTS`, read the memfd, answer through the pipe (its uppercased
/// contents), through the passed socket and through stdin's socket.
pub fn peer() -> i32 {
    let sock = std::io::stdin();
    let mut data = [0u8; 64];
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(4))];
    let mut control = RecvAncillaryBuffer::new(&mut space);
    let got = match rustix::net::recvmsg(
        sock.as_fd(),
        &mut [IoSliceMut::new(&mut data)],
        &mut control,
        RecvFlags::CMSG_CLOEXEC,
    ) {
        Ok(m) => m.bytes,
        Err(e) => {
            eprintln!("unix-peer: recvmsg: {e}");
            return 1;
        }
    };
    let mut fds: Vec<OwnedFd> = Vec::new();
    for msg in control.drain() {
        if let RecvAncillaryMessage::ScmRights(r) = msg {
            fds.extend(r);
        }
    }
    if &data[..got] != b"take these" || fds.len() != 3 {
        eprintln!("unix-peer: got {:?} with {} descriptor(s)", String::from_utf8_lossy(&data[..got]), fds.len());
        return 1;
    }
    let mut passed = UnixStream::from(fds.pop().expect("3"));
    let mut pipe = File::from(fds.pop().expect("3"));
    let memfd = File::from(fds.pop().expect("3"));
    let mut text = vec![0u8; 26];
    if memfd.read_exact_at(&mut text, 0).is_err() {
        eprintln!("unix-peer: cannot read the memfd");
        return 1;
    }
    // The seals came along with the description: it cannot grow.
    let grow = memfd.set_len(1 << 20).is_err();
    text.make_ascii_uppercase();
    if pipe.write_all(&text).is_err() || !grow {
        eprintln!("unix-peer: pipe write failed or the sealed memfd grew");
        return 1;
    }
    drop(pipe);
    if passed.write_all(b"via a passed socket").is_err() {
        eprintln!("unix-peer: the passed socket does not write");
        return 1;
    }
    drop(passed);
    let _ = rustix::net::send(sock.as_fd(), b"done", SendFlags::empty());
    0
}

/// `lxtest unix-client PATH`: connect to a named stream socket, echo one
/// message uppercased; then send one datagram to `PATH.dgram`.
pub fn client(args: &[String]) -> i32 {
    let Some(path) = args.first() else { return 2 };
    let mut s = match UnixStream::connect(path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("unix-client: connect {path}: {e}");
            return 1;
        }
    };
    let mut buf = [0u8; 32];
    let n = s.read(&mut buf).unwrap_or(0);
    let reply = buf[..n].to_ascii_uppercase();
    if s.write_all(&reply).is_err() {
        return 1;
    }
    let d = match UnixDatagram::unbound() {
        Ok(d) => d,
        Err(_) => return 1,
    };
    if d.send_to(b"datagram from the client", format!("{path}.dgram")).is_err() {
        return 1;
    }
    0
}

fn t_unix() -> Outcome {
    // A socketpair to a child, a sealed memfd and a pipe across it.
    let (mine, theirs) = io("socketpair", UnixStream::pair())?;
    let mut child = io(
        "spawn unix-peer",
        Command::new("/bin/lxtest").arg("unix-peer").stdin(Stdio::from(OwnedFd::from(theirs))).spawn(),
    )?;
    let memfd = io(
        "memfd_create",
        rustix::fs::memfd_create("lxtest-desktop", MemfdFlags::CLOEXEC | MemfdFlags::ALLOW_SEALING),
    )?;
    let memfd = File::from(memfd);
    io("memfd write", memfd.write_all_at(b"abcdefghijklmnopqrstuvwxyz", 0))?;
    io("F_ADD_SEALS", rustix::fs::fcntl_add_seals(&memfd, SealFlags::GROW | SealFlags::SHRINK))?;
    let seals = io("F_GET_SEALS", rustix::fs::fcntl_get_seals(&memfd))?;
    check!(seals.contains(SealFlags::GROW | SealFlags::SHRINK), "seals {seals:?}");
    check!(memfd.set_len(4).is_err(), "a sealed memfd shrank");
    let (pipe_r, pipe_w) = io("pipe", rustix::pipe::pipe())?;
    // An AF_UNIX socket travels too, under the cycle-free rule: never into
    // its own receive queue.
    let (mut side, side_theirs) = io("socketpair", UnixStream::pair())?;
    {
        let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
        let mut control = SendAncillaryBuffer::new(&mut space);
        let fds = [side.as_fd()];
        check!(control.push(SendAncillaryMessage::ScmRights(&fds)), "SCM_RIGHTS does not fit");
        let r = rustix::net::sendmsg(&side_theirs, &[IoSlice::new(b"x")], &mut control, SendFlags::empty());
        check!(r == Err(rustix::io::Errno::TOOMANYREFS), "a socket into its own queue: {r:?}");
    }
    {
        let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(3))];
        let mut control = SendAncillaryBuffer::new(&mut space);
        let fds = [memfd.as_fd(), pipe_w.as_fd(), side_theirs.as_fd()];
        check!(control.push(SendAncillaryMessage::ScmRights(&fds)), "SCM_RIGHTS does not fit");
        let n = io(
            "sendmsg",
            rustix::net::sendmsg(&mine, &[IoSlice::new(b"take these")], &mut control, SendFlags::empty()),
        )?;
        check!(n == 10, "sendmsg sent {n}");
    }
    drop(pipe_w); // the child holds the only write end now
    drop(side_theirs); // and the only reference to the passed socket
    let mut answer = String::new();
    io("pipe read", File::from(pipe_r).read_to_string(&mut answer))?;
    check!(answer == "ABCDEFGHIJKLMNOPQRSTUVWXYZ", "the child answered {answer:?}");
    let mut via = String::new();
    io("passed socket read", side.read_to_string(&mut via))?;
    check!(via == "via a passed socket", "through the passed socket: {via:?}");
    check!(readable(mine.as_fd(), 5000)?, "epoll: the socket never became readable");
    let mut done = [0u8; 8];
    let n = io("recv", (&mine).read(&mut done))?;
    check!(&done[..n] == b"done", "child said {:?}", &done[..n]);
    let status = io("wait unix-peer", child.wait())?;
    check!(status.code() == Some(0), "unix-peer exit {status:?}");

    // Named sockets: a listener and a datagram socket on AetherionFS paths.
    let path = "/tmp/desktop.sock";
    let dpath = format!("{path}.dgram");
    let _ = fs::remove_file(path);
    let _ = fs::remove_file(&dpath);
    let listener = io("bind stream", UnixListener::bind(path))?;
    let dgram = io("bind datagram", UnixDatagram::bind(&dpath))?;
    let meta = io("stat socket", fs::metadata(path))?;
    check!(std::os::unix::fs::FileTypeExt::is_socket(&meta.file_type()), "{path} is not a socket node");
    let mut client = io("spawn unix-client", Command::new("/bin/lxtest").args(["unix-client", path]).spawn())?;
    check!(readable(listener.as_fd(), 5000)?, "epoll: no pending connection");
    let (mut conn, _) = io("accept", listener.accept())?;
    io("send", conn.write_all(b"named stream"))?;
    let mut buf = [0u8; 32];
    let n = io("recv", conn.read(&mut buf))?;
    check!(&buf[..n] == b"NAMED STREAM", "echo {:?}", &buf[..n]);
    check!(readable(dgram.as_fd(), 5000)?, "epoll: no datagram");
    let n = io("recv_from", dgram.recv(&mut buf))?;
    check!(&buf[..n] == b"datagram from the client", "datagram {:?}", &buf[..n]);
    let status = io("wait unix-client", client.wait())?;
    check!(status.code() == Some(0), "unix-client exit {status:?}");
    drop((listener, dgram, conn));
    io("unlink socket", fs::remove_file(path))?;
    io("unlink datagram socket", fs::remove_file(&dpath))?;
    Ok("socketpair + SCM_RIGHTS (sealed memfd, pipe, a socket) to a child, named stream + datagram, epoll".into())
}

// ---- rename ----------------------------------------------------------------------------

fn t_rename() -> Outcome {
    let base = "/tmp/rename";
    let _ = fs::remove_dir_all(base);
    io("mkdir", fs::create_dir_all(format!("{base}/a/sub")))?;
    io("write", fs::write(format!("{base}/a/sub/file"), b"payload"))?;
    // An open file keeps working across the rename of its directory.
    let mut open = io("open", OpenOptions::new().append(true).open(format!("{base}/a/sub/file")))?;
    io("rename dir", fs::rename(format!("{base}/a"), format!("{base}/b")))?;
    io("append after rename", open.write_all(b"+more"))?;
    drop(open);
    let got = io("read moved", fs::read(format!("{base}/b/sub/file")))?;
    check!(got == b"payload+more", "moved file holds {:?}", String::from_utf8_lossy(&got));
    check!(fs::metadata(format!("{base}/a")).is_err(), "old directory still there");
    // Replace an existing file atomically.
    io("write x", fs::write(format!("{base}/x"), b"x"))?;
    io("write y", fs::write(format!("{base}/y"), b"y"))?;
    io("rename over", fs::rename(format!("{base}/x"), format!("{base}/y")))?;
    check!(io("read y", fs::read(format!("{base}/y")))? == b"x", "rename did not replace");
    // renameat2: NOREPLACE refuses, EXCHANGE swaps.
    io("write z", fs::write(format!("{base}/z"), b"z"))?;
    let cwd = rustix::fs::CWD;
    let r = rustix::fs::renameat_with(cwd, format!("{base}/z"), cwd, format!("{base}/y"), RenameFlags::NOREPLACE);
    check!(r == Err(rustix::io::Errno::EXIST), "RENAME_NOREPLACE onto a file: {r:?}");
    io(
        "RENAME_EXCHANGE",
        rustix::fs::renameat_with(cwd, format!("{base}/z"), cwd, format!("{base}/y"), RenameFlags::EXCHANGE),
    )?;
    check!(io("read y", fs::read(format!("{base}/y")))? == b"z", "exchange: y");
    check!(io("read z", fs::read(format!("{base}/z")))? == b"x", "exchange: z");
    // A directory cannot move into itself.
    let r = fs::rename(format!("{base}/b"), format!("{base}/b/sub/inner"));
    check!(r.as_ref().err().and_then(|e| e.raw_os_error()) == Some(22), "dir into itself: {r:?}");
    io("cleanup", fs::remove_dir_all(base))?;
    Ok("files, directories (open file kept), replace, RENAME_NOREPLACE -> EEXIST, RENAME_EXCHANGE, loops -> EINVAL"
        .into())
}

// ---- DRM page flips + vblank -------------------------------------------------------------

struct Card(File);

impl AsFd for Card {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.0.as_fd()
    }
}

impl drm::Device for Card {}
impl drm::control::Device for Card {}

fn t_drm() -> Outcome {
    let file = io("open card0", OpenOptions::new().read(true).write(true).open("/dev/dri/card0"))?;
    let card = Card(file);
    let driver = io("VERSION", card.get_driver())?;
    let name = driver.name().to_string_lossy().into_owned();
    let res = io("GETRESOURCES", card.resource_handles())?;
    let con = res
        .connectors()
        .iter()
        .filter_map(|&c| card.get_connector(c, false).ok())
        .find(|c| c.state() == connector::State::Connected && !c.modes().is_empty())
        .ok_or("no connected connector")?;
    let mode = con.modes()[0];
    let (w, h) = mode.size();
    let (w, h) = (u32::from(w), u32::from(h));
    let crtc = *res.crtcs().first().ok_or("no crtc")?;
    let mut bufs = Vec::new();
    let mut fbs = Vec::new();
    for shade in [0x0020_4080u32, 0x0080_4020] {
        let mut db = io("CREATE_DUMB", card.create_dumb_buffer((w, h), DrmFourcc::Xrgb8888, 32))?;
        {
            let mut map = io("MAP_DUMB", card.map_dumb_buffer(&mut db))?;
            for px in map.as_mut().as_chunks_mut::<4>().0 {
                px.copy_from_slice(&shade.to_le_bytes());
            }
        }
        fbs.push(io("ADDFB", card.add_framebuffer(&db, 24, 32))?);
        bufs.push(db);
    }
    io("SETCRTC", card.set_crtc(crtc, Some(fbs[0]), (0, 0), &[con.handle()], Some(mode)))?;

    // A flip completes on the vblank clock: epoll first, then the event.
    let mut t0 = Instant::now();
    io("PAGE_FLIP", card.page_flip(crtc, fbs[1], PageFlipFlags::EVENT, None))?;
    let mut again = card.page_flip(crtc, fbs[0], PageFlipFlags::EVENT, None);
    if again.is_ok() {
        // The first flip was due at the next vblank boundary, which came
        // before the second call (it can be microseconds away), so that call
        // queued a flip of its own. Let both complete, then try again right
        // after a boundary: the first flip then has a whole frame to go.
        let mut events = 0;
        while events < 2 {
            check!(readable(card.as_fd(), 1000)?, "epoll: {events} of 2 flips completed");
            events += io("read events", card.receive_events())?.filter(|e| matches!(e, Event::PageFlip(_))).count();
        }
        t0 = Instant::now();
        io("PAGE_FLIP", card.page_flip(crtc, fbs[1], PageFlipFlags::EVENT, None))?;
        again = card.page_flip(crtc, fbs[0], PageFlipFlags::EVENT, None);
    }
    check!(again.as_ref().err().and_then(|e| e.raw_os_error()) == Some(16), "second flip while pending: {again:?}");
    check!(readable(card.as_fd(), 1000)?, "epoll: the card never became readable after PAGE_FLIP");
    let flip_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let mut flipped = None;
    for e in io("read events", card.receive_events())? {
        if let Event::PageFlip(f) = e {
            flipped = Some((f.frame, f.crtc));
        }
    }
    let (frame, on) = flipped.ok_or("no page-flip event")?;
    check!(on == crtc, "flip event for {on:?}");
    let shown = io("GETCRTC", card.get_crtc(crtc))?;
    check!(shown.framebuffer() == Some(fbs[1]), "the flip did not show the second buffer");

    // WAIT_VBLANK: blocking, then as an event; ten blocking waits measure the rate.
    // The rate comes from the sequence numbers, so a slow (emulated) CPU that
    // misses frames between calls still measures the clock, not itself.
    let start = io("WAIT_VBLANK", card.wait_vblank(VblankWaitTarget::Relative(1), VblankWaitFlags::empty(), 0, 0))?;
    let t1 = Instant::now();
    let mut last = start.frame();
    for _ in 0..10 {
        let r = io("WAIT_VBLANK", card.wait_vblank(VblankWaitTarget::Relative(1), VblankWaitFlags::empty(), 0, 0))?;
        check!(r.frame() > last, "vblank sequence {} after {last}", r.frame());
        last = r.frame();
    }
    let hz = f64::from(last - start.frame()) / t1.elapsed().as_secs_f64();
    check!((40.0..=80.0).contains(&hz), "vblank rate {hz:.1} Hz");
    io("WAIT_VBLANK(EVENT)", card.wait_vblank(VblankWaitTarget::Relative(2), VblankWaitFlags::EVENT, 0, 42))?;
    check!(readable(card.as_fd(), 1000)?, "epoll: no vblank event");
    let mut vblank = None;
    for e in io("read events", card.receive_events())? {
        if let Event::Vblank(v) = e {
            vblank = Some(v.frame);
        }
    }
    let vframe = vblank.ok_or("no vblank event")?;
    check!(vframe >= last + 2, "vblank event for frame {vframe}, expected at least {}", last + 2);

    io("SETCRTC(off)", card.set_crtc(crtc, None, (0, 0), &[], None))?;
    for fb in fbs {
        io("RMFB", card.destroy_framebuffer(fb))?;
    }
    for db in bufs {
        io("DESTROY_DUMB", card.destroy_dumb_buffer(db))?;
    }
    Ok(format!(
        "{name} {w}x{h}@{}: flip event frame {frame} after {flip_ms:.1} ms (busy while pending), vblank {hz:.0} Hz blocking + event",
        mode.vrefresh()
    ))
}

// ---- terminal size --------------------------------------------------------------------

/// `TIOCGWINSZ` on stdin: the framebuffer console's grid (the harness checks
/// it against the kernel's `console CxR cells` boot line), and
/// `TIOCSWINSZ` round-trips before the size is put back.
fn t_winsize() -> Outcome {
    use rustix::termios::{Winsize, tcgetwinsize, tcsetwinsize};
    let stdin = std::io::stdin();
    let ws = io("TIOCGWINSZ", tcgetwinsize(stdin.as_fd()))?;
    check!(ws.ws_row > 0 && ws.ws_col > 0, "empty window size {}x{}", ws.ws_row, ws.ws_col);
    let set = Winsize { ws_row: 40, ws_col: 132, ws_xpixel: 0, ws_ypixel: 0 };
    io("TIOCSWINSZ", tcsetwinsize(stdin.as_fd(), set))?;
    let back = io("TIOCGWINSZ", tcgetwinsize(stdin.as_fd()))?;
    check!((back.ws_row, back.ws_col) == (40, 132), "TIOCSWINSZ 40x132 read back as {}x{}", back.ws_row, back.ws_col);
    io("TIOCSWINSZ", tcsetwinsize(stdin.as_fd(), ws))?;
    Ok(format!(
        "{} rows x {} columns ({}x{} px), TIOCSWINSZ round-trips",
        ws.ws_row, ws.ws_col, ws.ws_xpixel, ws.ws_ypixel
    ))
}

// ---- evdev + terminal ---------------------------------------------------------------------

/// `struct input_event` (24 bytes): time, type, code, value.
fn events(raw: &[u8]) -> Vec<(u16, u16, i32)> {
    raw.as_chunks::<24>()
        .0
        .iter()
        .map(|e| {
            (
                u16::from_le_bytes([e[16], e[17]]),
                u16::from_le_bytes([e[18], e[19]]),
                i32::from_le_bytes([e[20], e[21], e[22], e[23]]),
            )
        })
        .collect()
}

/// Read evdev records from `f` until `done` says enough, or the deadline.
fn collect(
    f: &mut File,
    deadline: Instant,
    done: impl Fn(&[(u16, u16, i32)]) -> bool,
) -> Result<Vec<(u16, u16, i32)>, String> {
    let mut all = Vec::new();
    while !done(&all) {
        let left = deadline.saturating_duration_since(Instant::now());
        check!(!left.is_zero(), "timed out with {} event(s): {all:?}", all.len());
        if !readable(f.as_fd(), left.as_millis() as u64)? {
            continue;
        }
        let mut buf = [0u8; 24 * 32];
        let n = io("read evdev", f.read(&mut buf))?;
        check!(n % 24 == 0 && n > 0, "short evdev read {n}");
        all.extend(events(&buf[..n]));
    }
    Ok(all)
}

fn t_input() -> Outcome {
    input_as("lxtest-desktop")
}

/// The evdev + terminal check; `who` names the ready line.
fn input_as(who: &str) -> Outcome {
    const EV_SYN: u16 = 0;
    const EV_KEY: u16 = 1;
    const EV_REL: u16 = 2;
    let mut kbd = io("open event0", File::open("/dev/input/event0"))?;
    let mut mouse = io("open event1", File::open("/dev/input/event1"))?;
    let stdin = std::io::stdin();
    let t = io("TCGETS", rustix::termios::tcgetattr(stdin.as_fd()))?;
    let canonical = t.local_modes.contains(rustix::termios::LocalModes::ICANON);
    check!(canonical, "stdin is not in canonical mode");
    // The harness injects input when it sees this line (the same line the
    // xhci self-test prints).
    println!("{who}: ready for input, run (evdev + tty)");
    let _ = std::io::stdout().flush();
    let deadline = Instant::now() + Duration::from_secs(30);
    let presses = |evs: &[(u16, u16, i32)]| -> Vec<u16> {
        evs.iter().filter(|e| e.0 == EV_KEY && e.2 == 1).map(|e| e.1).collect()
    };
    let keys = collect(&mut kbd, deadline, |evs| presses(evs).contains(&28))?;
    check!(presses(&keys) == [35, 23, 42, 2, 28], "keyboard presses {:?}", presses(&keys));
    check!(keys.iter().any(|e| e.0 == EV_SYN), "no SYN_REPORT from the keyboard");
    let moves = collect(&mut mouse, deadline, |evs| evs.iter().any(|e| e.0 == EV_KEY && e.1 == 0x110 && e.2 == 0))?;
    let dx: i32 = moves.iter().filter(|e| e.0 == EV_REL && e.1 == 0).map(|e| e.2).sum();
    let dy: i32 = moves.iter().filter(|e| e.0 == EV_REL && e.1 == 1).map(|e| e.2).sum();
    check!((dx, dy) == (20, -10), "mouse moved ({dx}, {dy})");
    // The same keys as one canonical line on the terminal.
    let mut line = String::new();
    io("read stdin", stdin.read_line(&mut line))?;
    check!(line == "hi!\n", "terminal line {line:?}");
    Ok(format!(
        "{} keyboard + {} mouse events (keys [35, 23, 42, 2, 28], dx 20 dy -10 + click), tty line \"hi!\"",
        keys.len(),
        moves.len()
    ))
}

/// `lxtest reboot`: `reboot(2)` refusals, then a real restart (never
/// returns). Run by the reboot self-test only.
pub fn reboot(args: &[String]) -> i32 {
    use rustix::system::RebootCommand;
    match args.first().map(String::as_str) {
        // A process without the power capability (spawned read-only).
        Some("denied") => match rustix::system::reboot(RebootCommand::Restart) {
            Err(rustix::io::Errno::PERM) => {
                println!("lxtest-reboot: without the power capability: EPERM");
                0
            }
            other => {
                println!("lxtest-reboot: unprivileged reboot gave {other:?}");
                1
            }
        },
        _ => {
            // CAD_OFF is accepted (and changes nothing here); then restart.
            if let Err(e) = rustix::system::reboot(RebootCommand::CadOff) {
                println!("lxtest-reboot: CAD_OFF: {e}");
                return 1;
            }
            println!("lxtest-reboot: restarting the machine");
            let _ = std::io::stdout().flush();
            let r = rustix::system::reboot(RebootCommand::Restart);
            println!("lxtest-reboot: still running after RESTART: {r:?}");
            1
        }
    }
}

/// Ctrl+C and Ctrl+D from the USB keyboard (xtask presses them when it sees
/// the ready line): a sleeping child in the terminal's foreground ends with
/// `SIGINT`, then `^D` on an empty line gives this process end of file.
fn t_ctrl() -> Outcome {
    ctrl_as("lxtest-desktop")
}

/// The Ctrl+C / Ctrl+D check; `who` names the ready line.
fn ctrl_as(who: &str) -> Outcome {
    use rustix::process::{Pid, getpid};
    use rustix::termios::{tcgetpgrp, tcsetpgrp};
    use std::os::unix::process::CommandExt;
    use std::os::unix::process::ExitStatusExt;
    let stdin = std::io::stdin();
    // In a process group of its own, as a shell starts a foreground job.
    let mut child = io("spawn sleep", Command::new(crate::SELF).args(["sleep", "60000"]).process_group(0).spawn())?;
    let pid = Pid::from_child(&child);
    let fg = tcsetpgrp(stdin.as_fd(), pid).and_then(|()| tcgetpgrp(stdin.as_fd()));
    if fg != Ok(pid) {
        let _ = child.kill();
        let _ = child.wait();
        return Err(format!("TIOCSPGRP to the child: {fg:?}"));
    }
    println!("{who}: ready for control keys");
    let _ = std::io::stdout().flush();
    let deadline = Instant::now() + Duration::from_secs(30);
    let status = loop {
        match io("wait", child.try_wait())? {
            Some(st) => break st,
            None if Instant::now() > deadline => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = tcsetpgrp(stdin.as_fd(), getpid());
                return Err("Ctrl+C did not end the foreground child".into());
            }
            None => std::thread::sleep(Duration::from_millis(20)),
        }
    };
    io("TIOCSPGRP back", tcsetpgrp(stdin.as_fd(), getpid()))?;
    check!(status.signal() == Some(2), "foreground child ended with {status:?}, not SIGINT");
    let mut line = String::new();
    let n = io("read stdin", stdin.read_line(&mut line))?;
    check!(n == 0, "Ctrl+D on an empty line read {line:?}, not end of file");
    Ok("Ctrl+C ended the foreground child with SIGINT; Ctrl+D on an empty line: end of file".into())
}

/// Keys without a character from the USB keyboard (xtask types Up, Delete,
/// F1, Home, Alt+x, Enter on each ready line): Linux's console sequences,
/// first inside a canonical line, then in raw mode with cursor-key mode on
/// (`ESC [ ? 1 h`: Up becomes `ESC O A`).
fn t_keys() -> Outcome {
    use rustix::termios::{LocalModes, OptionalActions, tcgetattr, tcsetattr};
    let stdin = std::io::stdin();
    let saved = io("TCGETS", tcgetattr(stdin.as_fd()))?;
    println!("lxtest-desktop: ready for cursor keys");
    let _ = std::io::stdout().flush();
    let mut line = String::new();
    io("read stdin", stdin.read_line(&mut line))?;
    check!(line == "\x1b[A\x1b[3~\x1b[[A\x1b[1~\x1bx\n", "canonical line {line:?}");
    let mut raw = saved.clone();
    raw.local_modes.remove(LocalModes::ICANON | LocalModes::ECHO);
    io("TCSETS raw", tcsetattr(stdin.as_fd(), OptionalActions::Now, &raw))?;
    print!("\x1b[?1h");
    println!("lxtest-desktop: ready for cursor keys (raw, cursor-key mode)");
    let _ = std::io::stdout().flush();
    let mut got = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut fd = File::from(io("dup stdin", stdin.as_fd().try_clone_to_owned())?);
    while !got.ends_with(b"\n") && Instant::now() < deadline {
        if readable(fd.as_fd(), 500)? {
            let mut b = [0u8; 64];
            let n = io("read raw", fd.read(&mut b))?;
            got.extend_from_slice(&b[..n]);
        }
    }
    print!("\x1b[?1l");
    let _ = std::io::stdout().flush();
    io("TCSETS back", tcsetattr(stdin.as_fd(), OptionalActions::Now, &saved))?;
    check!(got == b"\x1bOA\x1b[3~\x1b[[A\x1b[1~\x1bx\n", "raw bytes {got:?}");
    Ok("Up, Delete, F1, Home, Alt+x: ESC [ A, ESC [ 3 ~, ESC [ [ A, ESC [ 1 ~, ESC x in a canonical line; raw in cursor-key mode: ESC O A".into())
}

/// A new unlocked pair: (master, slave path).
fn open_pty() -> Result<(File, String), String> {
    use rustix::pty::{OpenptFlags, openpt, ptsname, unlockpt};
    let m = io("open /dev/ptmx", openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY | OpenptFlags::CLOEXEC))?;
    io("unlockpt", unlockpt(&m))?;
    let name = io("ptsname", ptsname(&m, Vec::new()))?;
    let name = name.into_string().map_err(|e| format!("ptsname: {e}"))?;
    io("O_NONBLOCK", rustix::fs::fcntl_setfl(&m, rustix::fs::OFlags::NONBLOCK))?;
    Ok((File::from(m), name))
}

/// `lxtest setsid CMD ARGS` with the slave `path` as its stdio.
fn on_pty(path: &str, args: &[&str]) -> Result<std::process::Child, String> {
    use rustix::fs::{Mode, OFlags};
    use std::os::unix::process::CommandExt;
    let slave = File::from(io(
        "open the slave",
        rustix::fs::open(path, OFlags::RDWR | OFlags::NOCTTY | OFlags::CLOEXEC, Mode::empty()),
    )?);
    let (i, o) = (io("dup", slave.try_clone())?, io("dup", slave.try_clone())?);
    // The Command owns its copies of the slave: dropping it closes them, so
    // the child holds the only ones.
    let mut c = Command::new(crate::SELF);
    c.arg0("setsid").args(args).stdin(i).stdout(o).stderr(slave);
    io("spawn on the pty", c.spawn())
}

/// Read the master until `want` has arrived (or 10 s passed).
fn read_until(m: &mut File, want: &[u8]) -> Result<Vec<u8>, String> {
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut got = Vec::new();
    let mut buf = [0u8; 256];
    while !got.windows(want.len()).any(|w| w == want) {
        match m.read(&mut buf) {
            Ok(n) => got.extend_from_slice(&buf[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                if Instant::now() > deadline {
                    return Err(format!(
                        "waited for {:?}, read {:?}",
                        String::from_utf8_lossy(want),
                        String::from_utf8_lossy(&got)
                    ));
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(e) => return Err(format!("read the master: {e} after {:?}", String::from_utf8_lossy(&got))),
        }
    }
    Ok(got)
}

/// Wait for `child` (10 s at most).
fn wait_child(child: &mut std::process::Child, what: &str) -> Result<std::process::ExitStatus, String> {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Some(st) = io("wait", child.try_wait())? {
            return Ok(st);
        }
        if Instant::now() > deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!("{what} did not end"));
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// Whether process `pid`'s controlling terminal is `/dev/pts/N`
/// (`/proc/PID/stat` `tty_nr`).
fn has_ctty(pid: u32, path: &str) -> bool {
    let Some(n) = path.strip_prefix("/dev/pts/").and_then(|n| n.parse::<u64>().ok()) else { return false };
    let Ok(s) = fs::read_to_string(format!("/proc/{pid}/stat")) else { return false };
    let f: Vec<&str> = s.rsplit_once(") ").map_or(Vec::new(), |(_, r)| r.split(' ').collect());
    f.get(4).and_then(|t| t.parse::<u64>().ok()) == Some(136 << 8 | n)
}

fn t_pty() -> Outcome {
    use std::os::unix::process::ExitStatusExt;
    // A shell on a pty: typed text echoes, its output comes back with \r\n,
    // ^D on an empty line ends it.
    let (mut m, path) = open_pty()?;
    let mut sh = on_pty(&path, &["sh"])?;
    io("type", m.write_all(b"echo hi\n"))?;
    let got = read_until(&mut m, b"hi\r\nhi\r\n").inspect_err(|_| {
        let _ = sh.kill();
        let _ = sh.wait();
    })?;
    check!(got.starts_with(b"echo hi\r\n"), "no echo first: {:?}", String::from_utf8_lossy(&got));
    let sh_pid = sh.id();
    check!(has_ctty(sh_pid, &path), "{path} is not the shell's controlling terminal");
    io("type ^D", m.write_all(b"\x04"))?;
    let st = wait_child(&mut sh, "the shell")?;
    check!(st.code() == Some(0), "the shell ended with {st:?} after ^D");
    // Its slave side is closed now: the master reads EIO.
    let mut buf = [0u8; 16];
    let eio = m.read(&mut buf).map_err(|e| e.raw_os_error());
    check!(eio == Err(Some(5)), "master read after the slave closed: {eio:?}, not EIO");

    // ^C ends the foreground group of a second pair (a sleeping session
    // leader and the child it forked), with SIGINT.
    let (mut m2, path2) = open_pty()?;
    let mut sleeper = on_pty(&path2, &["family", "60000"])?;
    let got = read_until(&mut m2, b"\r\n").inspect_err(|_| {
        let _ = sleeper.kill();
        let _ = sleeper.wait();
    })?;
    let text = String::from_utf8_lossy(&got);
    let Some(kid) = text.trim().strip_prefix("family-child ").and_then(|p| p.parse::<u32>().ok()) else {
        let _ = sleeper.kill();
        let _ = sleeper.wait();
        return Err(format!("family printed {text:?}"));
    };
    let deadline = Instant::now() + Duration::from_secs(10);
    while !has_ctty(sleeper.id(), &path2) {
        if Instant::now() > deadline {
            let _ = sleeper.kill();
            let _ = sleeper.wait();
            return Err(format!("{path2} never became the sleeper's controlling terminal"));
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    io("type ^C", m2.write_all(b"\x03"))?;
    let st = wait_child(&mut sleeper, "the sleeper")?;
    check!(st.signal() == Some(2), "the sleeper ended with {st:?}, not SIGINT");
    // Its child was in the same foreground group: gone too (an orphan is
    // reaped as it ends).
    let deadline = Instant::now() + Duration::from_secs(10);
    while fs::metadata(format!("/proc/{kid}")).is_ok() {
        check!(Instant::now() < deadline, "the sleeper's child {kid} outlived ^C");
        std::thread::sleep(Duration::from_millis(10));
    }
    read_until(&mut m2, b"^C\r\n")?;
    drop((m, m2));
    let left: Vec<_> =
        io("/dev/pts", fs::read_dir("/dev/pts"))?.filter_map(Result::ok).map(|e| e.file_name()).collect();
    check!(left.is_empty(), "pairs left in /dev/pts: {left:?}");
    Ok(format!(
        "sh on {path}: \"echo hi\" echoed and answered (\\r\\n), ^D ended it, master EIO; ^C ended a session leader and its child on {path2} with SIGINT; /dev/pts empty again"
    ))
}
