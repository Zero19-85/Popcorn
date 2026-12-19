//! `nt-test unlinked` (PUI-48): what `wineserver` does with its section
//! files, from Ring 3:
//!
//! * open a file, unlink it, size it and map it `MAP_SHARED`: the mapping,
//!   `pread` / `pwrite` and `fstat` (`st_nlink` 0) all reach the one file;
//! * `MAP_FIXED` at `KUSER_SHARED_DATA` (`0x7ffe0000`) over nothing, over
//!   an anonymous rw- mapping and over a `PROT_NONE` reservation;
//! * a file created at the unlinked file's path is another file: neither
//!   mapping sees the other's bytes;
//! * the descriptor passed to a forked child over a Unix socket
//!   (`SCM_RIGHTS`) after the parent closed it maps the same pages there
//!   (also at `0x7ffe0000`): stores cross both ways.
//!
//! The kernel's self-test checks that the volume let go of both unlinked
//! files after the run (no orphan left).

use std::fs::{self, File, OpenOptions};
use std::os::unix::fs::{FileExt, MetadataExt};
use std::os::unix::net::UnixStream;

use crate::R;
use crate::sys::{self, Mapping, Over};

const PATH: &str = "/tmp/nt-unlinked";
/// Where Wine maps `KUSER_SHARED_DATA`.
const KUSD: u64 = 0x7ffe_0000;
const SIZE: usize = 0x1_0000;

type F<T> = Result<T, String>;

pub fn run() -> R {
    match probe() {
        Ok(()) => {
            println!(
                "nt-test: unlinked: open -> unlink -> mmap(MAP_SHARED) (st_nlink 0, pread/pwrite coherent); MAP_FIXED at 0x7ffe0000 over nothing, anonymous rw and PROT_NONE; a new file at the old path is another file; the unlinked descriptor passed over SCM_RIGHTS maps the same pages in a forked child"
            );
            Ok(())
        }
        Err(e) => {
            println!("nt-test: FAIL unlinked: {e}");
            Err(())
        }
    }
}

fn rw_create(path: &str) -> F<File> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(path)
        .map_err(|e| format!("open {path}: {e}"))
}

fn bytes(m: &Mapping, off: usize, n: usize) -> F<Vec<u8>> {
    let mut b = vec![0u8; n];
    if !m.read(off, &mut b) {
        return Err(format!("read {n} bytes at {off:#x} outside the mapping"));
    }
    Ok(b)
}

fn expect(what: &str, got: &[u8], want: &[u8]) -> F<()> {
    if got != want {
        return Err(format!("{what}: {:?}, expected {:?}", String::from_utf8_lossy(got), String::from_utf8_lossy(want)));
    }
    Ok(())
}

fn probe() -> F<()> {
    let _ = fs::remove_file(PATH);
    // The client is forked first: it inherits neither the file nor a
    // mapping, and waits in recvmsg for the descriptor.
    let (a, c) = UnixStream::pair().map_err(|e| format!("socketpair: {e}"))?;
    let pid = match sys::fork().map_err(|e| format!("fork: errno {e}"))? {
        0 => sys::exit_now(match child(&c) {
            Ok(()) => 0,
            Err(e) => {
                println!("nt-test: FAIL unlinked (child): {e}");
                1
            }
        }),
        pid => pid,
    };
    let r = server(&a);
    // Whatever happened, the client must not be left waiting.
    drop(a);
    let status = sys::wait_pid(pid).map_err(|e| format!("wait4: errno {e}"))?;
    let m = r?;
    if status != 0 {
        return Err(format!("child status {status:#x}"));
    }
    expect("the child's store", &bytes(&m, 4096, 14)?, b"from the child")?;
    Ok(())
}

/// wineserver's side; returns its mapping of the unlinked section.
fn server(sock: &UnixStream) -> F<Mapping> {
    // A wineserver section: open, unlink, size, map.
    let f = rw_create(PATH)?;
    f.write_all_at(b"wine section\0\0\0\0", 0).map_err(|e| format!("write: {e}"))?;
    fs::remove_file(PATH).map_err(|e| format!("unlink: {e}"))?;
    if fs::metadata(PATH).is_ok() {
        return Err("the name outlived unlink".into());
    }
    f.set_len(SIZE as u64).map_err(|e| format!("ftruncate after unlink: {e}"))?;
    let st = f.metadata().map_err(|e| format!("fstat after unlink: {e}"))?;
    if (st.nlink(), st.len()) != (0, SIZE as u64) {
        return Err(format!("fstat after unlink: st_nlink {} size {}, expected 0 and {SIZE}", st.nlink(), st.len()));
    }
    let m = Mapping::new(&f, 0, SIZE).map_err(|e| format!("mmap(MAP_SHARED) of an unlinked file: errno {e}"))?;
    expect("mapping", &bytes(&m, 0, 12)?, b"wine section")?;
    if !m.write(0x8000, b"stored\0\0") {
        return Err("store into the mapping".into());
    }
    let mut b = [0u8; 6];
    f.read_exact_at(&mut b, 0x8000).map_err(|e| format!("pread after unlink: {e}"))?;
    expect("pread of a store", &b, b"stored")?;
    f.write_all_at(b"written!", 0x8008).map_err(|e| format!("pwrite after unlink: {e}"))?;
    expect("mapping after pwrite", &bytes(&m, 0x8008, 8)?, b"written!")?;

    // KUSER_SHARED_DATA: over nothing, anonymous rw-, a reservation.
    for over in [Over::Nothing, Over::AnonymousRw, Over::Reservation] {
        let k = Mapping::fixed(&f, KUSD, 0x8000, 0x8000, over)
            .map_err(|e| format!("mmap(MAP_SHARED|MAP_FIXED) at {KUSD:#x} over {over:?}: errno {e}"))?;
        if k.addr() != KUSD {
            return Err(format!("MAP_FIXED over {over:?} landed at {:#x}", k.addr()));
        }
        expect(&format!("0x7ffe0000 over {over:?}"), &bytes(&k, 0, 6)?, b"stored")?;
    }

    // A file created at the old path is another file.
    let g = rw_create(PATH)?;
    g.write_all_at(b"NEW OBJECT\0\0\0\0\0\0", 0).map_err(|e| format!("write the new file: {e}"))?;
    let mg = Mapping::new(&g, 0, 4096).map_err(|e| format!("mmap the new file: errno {e}"))?;
    expect("new file's mapping", &bytes(&mg, 0, 10)?, b"NEW OBJECT")?;
    expect("unlinked file's mapping", &bytes(&m, 0, 12)?, b"wine section")?;
    if !m.write(0, b"OLD OBJ\0") {
        return Err("store into the unlinked mapping".into());
    }
    expect("new file after a store to the old", &bytes(&mg, 0, 10)?, b"NEW OBJECT")?;
    let mut b = [0u8; 10];
    g.read_exact_at(&mut b, 0).map_err(|e| format!("pread the new file: {e}"))?;
    expect("new file's bytes", &b, b"NEW OBJECT")?;

    // To the client over SCM_RIGHTS, after the server closed it.
    sys::send_fd(sock, &f).map_err(|e| format!("sendmsg(SCM_RIGHTS): errno {e}"))?;
    drop((f, mg, g));
    fs::remove_file(PATH).map_err(|e| format!("unlink the new file: {e}"))?;
    Ok(m)
}

/// The client: map what the server passed and write back.
fn child(sock: &UnixStream) -> F<()> {
    let fd = sys::recv_fd(sock).map_err(|e| format!("recvmsg(SCM_RIGHTS): errno {e}"))?;
    let m = Mapping::new(&fd, 0, SIZE).map_err(|e| format!("mmap the passed descriptor: errno {e}"))?;
    expect("passed file", &bytes(&m, 0, 7)?, b"OLD OBJ")?;
    expect("passed file at 0x8000", &bytes(&m, 0x8000, 6)?, b"stored")?;
    let k = Mapping::fixed(&fd, KUSD, 0x8000, 0x8000, Over::Reservation)
        .map_err(|e| format!("child mmap at {KUSD:#x}: errno {e}"))?;
    expect("child's 0x7ffe0000", &bytes(&k, 0, 6)?, b"stored")?;
    if !m.write(4096, b"from the child\0\0") {
        return Err("child store".into());
    }
    Ok(())
}
