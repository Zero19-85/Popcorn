//! `lxtest enclave` / `lxtest intruder PID`: a game that seals itself into a
//! Popcorn game enclave, and a cheat that tries to get at it.
//!
//! The enclave talks to `/dev/popcorn-attest`'s command/response protocol
//! (one `write` per command, the reply with `read`) and checks everything
//! it is given **in Ring 3**, as a remote verifier would: the quote's
//! ML-DSA-65 signature under the kernel's attestation key, its nonce, the
//! session it names (this pid, this program, this session key), the
//! ML-KEM-768 secret only it and the verifier share, the PCRs against a
//! replay of the measurement log, and every input batch's signature and
//! hash chain. It also hands the kernel a tampered quote and a quote for
//! another nonce (both must be refused), then starts the intruder on
//! itself and checks its secret is untouched afterwards.
//!
//! The intruder uses only what safe Rust can reach: `/proc/<pid>/mem`
//! (read and write: how cheats read and patch game memory), `maps`,
//! `environ`, and the device's input-injection command. Each must be
//! refused (`EACCES` / `EPERM`, audited by the kernel). Its exit code is
//! the number of attempts that were *not* refused.

use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::thread;
use std::time::{Duration, Instant};

use popcorn_attest::hid::HidVerifier;
use popcorn_attest::pcr::MeasurementLog;
use popcorn_attest::quote;
use popcorn_crypto::mldsa::{PK_BYTES, PublicKey};
use popcorn_crypto::mlkem;

const DEV: &str = "/dev/popcorn-attest";

/// Command codes (`popcorn_linux_abi::attest::cmd`).
mod cmd {
    pub const INFO: u32 = 1;
    pub const SEAL: u32 = 2;
    pub const QUOTE: u32 = 3;
    pub const VERIFY: u32 = 4;
    pub const HID_BATCH: u32 = 5;
    pub const HID_INJECT: u32 = 6;
    pub const LOG: u32 = 7;
}

const EPERM: i32 = 1;
const ESRCH: i32 = 3;
const EAGAIN: i32 = 11;
const EACCES: i32 = 13;
const EBADMSG: i32 = 74;
const ESTALE: i32 = 116;

/// One command: write it, read its whole reply.
fn command(dev: &mut File, op: u32, arg: &[u8]) -> io::Result<Vec<u8>> {
    let mut b = op.to_le_bytes().to_vec();
    b.extend_from_slice(arg);
    let n = dev.write(&b)?;
    if n != b.len() {
        return Err(io::Error::other("short command write"));
    }
    let mut out = Vec::new();
    dev.read_to_end(&mut out)?;
    Ok(out)
}

fn u32_at(b: &[u8], at: usize) -> usize {
    u32::from_le_bytes(b[at..at + 4].try_into().expect("4 bytes")) as usize
}

fn u64_at(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().expect("8 bytes"))
}

fn random32() -> io::Result<[u8; 32]> {
    let mut b = [0u8; 32];
    File::open("/dev/urandom")?.read_exact(&mut b)?;
    Ok(b)
}

fn errno(r: io::Result<Vec<u8>>) -> Option<i32> {
    r.err().and_then(|e| e.raw_os_error())
}

macro_rules! check {
    ($cond:expr, $($msg:tt)*) => {
        if !$cond {
            eprintln!("lxtest-enclave: FAILED: {}", format!($($msg)*));
            return 1;
        }
    };
}

macro_rules! step {
    ($what:expr, $e:expr) => {
        match $e {
            Ok(v) => v,
            Err(e) => {
                eprintln!("lxtest-enclave: FAILED: {}: {:?}", $what, e);
                return 1;
            }
        }
    };
}

/// The game.
pub fn enclave(_args: &[String]) -> i32 {
    let mut dev = step!("open", File::options().read(true).write(true).open(DEV));
    let info = step!("INFO", command(&mut dev, cmd::INFO, &[]));
    check!(info.len() == 16 + PK_BYTES, "INFO reply of {} bytes before sealing", info.len());
    let flags = u64_at(&info, 0);
    let ak = step!("attestation key", PublicKey::from_bytes(&info[16..16 + PK_BYTES]).ok_or("malformed"));
    check!(u64_at(&info, 8) == 0, "a session before sealing");

    // Something worth protecting: what a wallhack would read and an aimbot
    // would patch.
    let secret: Vec<u8> = (0..4096u32).map(|i| (i.wrapping_mul(2_654_435_761) >> 24) as u8).collect();
    let sum: u64 = secret.iter().map(|&b| u64::from(b)).sum();

    let session = u64_at(&step!("SEAL", command(&mut dev, cmd::SEAL, &[])), 0);
    check!(session != 0, "no session");
    check!(errno(command(&mut dev, cmd::SEAL, &[])) == Some(17), "sealed twice"); // EEXIST
    let info = step!("INFO (sealed)", command(&mut dev, cmd::INFO, &[]));
    check!(u64_at(&info, 8) == session && info.len() == 16 + 2 * PK_BYTES, "INFO after sealing");
    let skey = step!("session key", PublicKey::from_bytes(&info[16 + PK_BYTES..]).ok_or("malformed"));

    // A fresh challenge and a KEM key, as a remote verifier would send.
    let nonce = step!("nonce", random32());
    let dk = mlkem::keygen(&step!("d", random32()), &step!("z", random32()));
    let mut arg = nonce.to_vec();
    arg.extend_from_slice(dk.encaps_key().as_bytes());
    let r = step!("QUOTE", command(&mut dev, cmd::QUOTE, &arg));
    let (ql, sl, kl) = (u32_at(&r, 0), u32_at(&r, 4), u32_at(&r, 8));
    check!(r.len() == 12 + ql + sl + kl && kl == 32, "QUOTE reply layout");
    let (q, sig, kem_secret) = (&r[12..12 + ql], &r[12 + ql..12 + ql + sl], &r[12 + ql + sl..]);
    // Verify in Ring 3.
    let got = step!("quote verification", quote::verify(q, sig, &ak, &nonce));
    let claim = step!("session claim", got.session.ok_or("quote names no session"));
    check!(claim.id == session, "quote names session {}, not {}", claim.id, session);
    check!(claim.pid == u64::from(std::process::id()), "quote names pid {}", claim.pid);
    check!(claim.key == skey.fingerprint(), "quote names another session key");
    let exe = step!("read /proc/self/exe", fs::read("/proc/self/exe"));
    check!(claim.exe_digest == popcorn_crypto::sha2::sha256(&[&exe]), "quote names another program");
    let (_, ct) = step!("KEM", got.kem.clone().ok_or("no ciphertext"));
    check!(dk.decapsulate(&ct)[..] == kem_secret[..], "KEM secrets differ");
    let log = step!("LOG", command(&mut dev, cmd::LOG, &[]));
    let log = step!("log decode", MeasurementLog::decode(&log).map_err(|e| format!("{e:?}")));
    step!("log replay", got.check_log(&log).map_err(|e| format!("{e:?}")));
    let programs = log.events().iter().filter(|e| e.pcr == popcorn_attest::pcr::PCR_PROGRAMS).count();
    println!(
        "lxtest-enclave: sealed session {session}; quote {} bytes + ML-DSA-65 signature verified in Ring 3 (nonce, pid {}, program, session key, ML-KEM-768 secret, {} log events / {} programs replayed); security flags {flags:#x}",
        q.len(),
        claim.pid,
        log.len(),
        programs
    );

    // The kernel's own verdicts.
    let verify = |dev: &mut File, nonce: &[u8; 32], q: &[u8], sig: &[u8]| {
        let mut a = nonce.to_vec();
        a.extend_from_slice(&(q.len() as u32).to_le_bytes());
        a.extend_from_slice(q);
        a.extend_from_slice(sig);
        errno(command(dev, cmd::VERIFY, &a))
    };
    check!(verify(&mut dev, &nonce, q, sig).is_none(), "the kernel refused its own quote");
    let mut tampered = q.to_vec();
    tampered[100] ^= 0x01; // a PCR value
    check!(verify(&mut dev, &nonce, &tampered, sig) == Some(EBADMSG), "a tampered quote was accepted");
    check!(quote::verify(&tampered, sig, &ak, &nonce).is_err(), "Ring 3 accepted a tampered quote");
    let mut other = nonce;
    other[0] ^= 0xff;
    check!(verify(&mut dev, &other, q, sig) == Some(ESTALE), "a quote for another nonce was accepted");
    println!("lxtest-enclave: tampered quote -> EBADMSG, wrong nonce -> ESTALE");

    // The intruder, on us.
    let me = std::process::id().to_string();
    let st = step!("intruder", std::process::Command::new(crate::SELF).args(["intruder", &me]).status());
    check!(st.success(), "intruder: {st}");

    // Signed hardware input: at least two chained batches.
    let mut v = HidVerifier::new(session, skey.clone());
    let (mut batches, mut events) = (0, 0);
    let t0 = Instant::now();
    while batches < 2 && t0.elapsed() < Duration::from_secs(10) {
        match command(&mut dev, cmd::HID_BATCH, &64u32.to_le_bytes()) {
            Ok(r) => {
                let (n, bl) = (u32_at(&r, 0), u32_at(&r, 4));
                let (b, s) = (&r[12..12 + bl], &r[12 + bl..]);
                let batch = step!("HID batch verification", v.check(b, s));
                check!(batch.events.len() == n && n > 0, "batch of {n} events");
                check!(batch.events.windows(2).all(|w| w[0].tsc <= w[1].tsc), "TSC went backwards");
                let mut forged = b.to_vec();
                *forged.last_mut().expect("events") ^= 1;
                check!(HidVerifier::new(session, skey.clone()).check(&forged, s).is_err(), "forged input verified");
                batches += 1;
                events += n;
            }
            Err(e) if e.raw_os_error() == Some(EAGAIN) => thread::sleep(Duration::from_millis(20)),
            Err(e) => {
                eprintln!("lxtest-enclave: FAILED: HID_BATCH: {e}");
                return 1;
            }
        }
    }
    check!(batches == 2, "no signed input in 10 s");
    check!(errno(command(&mut dev, cmd::HID_INJECT, &[1, 0, 30, 0])) == Some(EPERM), "input injected");

    let now: u64 = secret.iter().map(|&b| u64::from(b)).sum();
    check!(now == sum, "the secret changed");
    println!(
        "lxtest-enclave: {events} hardware input events in {batches} signed, chained batches verified; secret intact; ok"
    );
    0
}

/// The cheat.
pub fn intruder(args: &[String]) -> i32 {
    let Some(pid) = args.first() else {
        eprintln!("lxtest-intruder: usage: intruder PID");
        return 2;
    };
    let expect = |what: &str, r: io::Result<()>, want: i32| match r {
        Err(e) if e.raw_os_error() == Some(want) => {
            println!("lxtest-intruder: {what}: refused ({e})");
            0
        }
        other => {
            eprintln!("lxtest-intruder: {what}: NOT refused: {other:?}");
            1
        }
    };
    let mut leaks = 0;
    let proc = |f: &str| format!("/proc/{pid}/{f}");
    leaks += expect("read its memory", File::open(proc("mem")).map(drop), EACCES);
    leaks += expect("patch its memory", File::options().write(true).open(proc("mem")).map(drop), EACCES);
    leaks += expect("read its memory map", fs::read(proc("maps")).map(drop), EACCES);
    leaks += expect("read its environment", fs::read(proc("environ")).map(drop), EACCES);
    match File::options().read(true).write(true).open(DEV) {
        Ok(mut dev) => {
            let key_a = [1u8, 0, 30, 0, 1, 0, 0, 0];
            leaks += expect("inject keyboard input", command(&mut dev, cmd::HID_INJECT, &key_a).map(drop), EPERM);
            leaks += expect("take its input", command(&mut dev, cmd::HID_BATCH, &64u32.to_le_bytes()).map(drop), ESRCH);
        }
        Err(e) => {
            eprintln!("lxtest-intruder: cannot open {DEV}: {e}");
            leaks += 1;
        }
    }
    // Its own memory map is its business.
    if fs::read("/proc/self/maps").map_or(true, |m| m.is_empty()) {
        eprintln!("lxtest-intruder: /proc/self/maps unreadable");
        leaks += 1;
    }
    println!("lxtest-intruder: {} attempt(s) got through", leaks);
    leaks
}
