//! The Linux initial process stack (System V x86-64 ABI, as `execve`
//! leaves it): from `rsp` upwards `argc`, `argv[]`, NULL, `envp[]`, NULL,
//! auxiliary vector pairs ending in `AT_NULL`, then (higher) the 16
//! `AT_RANDOM` bytes, the platform string and the argument/environment
//! strings, with `AT_EXECFN`'s string at the very top. `rsp` is 16-byte
//! aligned at entry.

use alloc::vec::Vec;

use crate::errno::{E2BIG, Errno};

/// Auxiliary vector keys.
#[allow(missing_docs)]
pub mod at {
    pub const NULL: u64 = 0;
    pub const PHDR: u64 = 3;
    pub const PHENT: u64 = 4;
    pub const PHNUM: u64 = 5;
    pub const PAGESZ: u64 = 6;
    pub const BASE: u64 = 7;
    pub const FLAGS: u64 = 8;
    pub const ENTRY: u64 = 9;
    pub const UID: u64 = 11;
    pub const EUID: u64 = 12;
    pub const GID: u64 = 13;
    pub const EGID: u64 = 14;
    pub const PLATFORM: u64 = 15;
    pub const HWCAP: u64 = 16;
    pub const CLKTCK: u64 = 17;
    pub const SECURE: u64 = 23;
    pub const RANDOM: u64 = 25;
    pub const HWCAP2: u64 = 26;
    pub const EXECFN: u64 = 31;
}

/// Upper bound on argument + environment bytes (Linux: a quarter of the
/// stack limit; 128 KiB here).
pub const MAX_ARG_BYTES: usize = 128 << 10;
/// Upper bound on argument + environment strings.
pub const MAX_ARGS: usize = 4096;

/// What to place at the top of a stack.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StackImage {
    /// Initial `rsp` (points at `argc`, 16-byte aligned).
    pub sp: u64,
    /// Bytes for `[sp, top)`.
    pub bytes: Vec<u8>,
    /// Address of each `argv` string, then each `envp` string.
    pub strings: Vec<u64>,
}

/// Lay out the initial stack ending at `top` (exclusive, 16-byte aligned).
/// `aux` comes first in the vector; `AT_RANDOM`, `AT_PLATFORM`,
/// `AT_EXECFN` and `AT_NULL` are appended.
pub fn build(
    top: u64,
    argv: &[&[u8]],
    envp: &[&[u8]],
    aux: &[(u64, u64)],
    random: [u8; 16],
    execfn: &[u8],
) -> Result<StackImage, Errno> {
    const PLATFORM: &[u8] = b"x86_64";
    let strings: usize = argv.iter().chain(envp).map(|s| s.len() + 1).sum::<usize>() + execfn.len() + 1;
    if strings > MAX_ARG_BYTES || argv.len() + envp.len() > MAX_ARGS {
        return Err(E2BIG);
    }
    // String area (grows down from top): execfn, then envp (last first) and
    // argv, then platform and the random bytes.
    let mut cursor = top;
    let mut high: Vec<(u64, Vec<u8>)> = Vec::new();
    let mut put = |cursor: &mut u64, data: &[u8], nul: bool| -> u64 {
        let mut v = data.to_vec();
        if nul {
            v.push(0);
        }
        *cursor -= v.len() as u64;
        high.push((*cursor, v));
        *cursor
    };
    let execfn_at = put(&mut cursor, execfn, true);
    let mut env_at: Vec<u64> = envp.iter().rev().map(|s| put(&mut cursor, s, true)).collect();
    env_at.reverse();
    let mut arg_at: Vec<u64> = argv.iter().rev().map(|s| put(&mut cursor, s, true)).collect();
    arg_at.reverse();
    let platform_at = put(&mut cursor, PLATFORM, true);
    cursor &= !15;
    let random_at = put(&mut cursor, &random, false);
    cursor &= !15;

    let mut auxv: Vec<(u64, u64)> = aux.to_vec();
    auxv.extend([(at::RANDOM, random_at), (at::PLATFORM, platform_at), (at::EXECFN, execfn_at), (at::NULL, 0)]);
    let words = 1 + arg_at.len() + 1 + env_at.len() + 1 + 2 * auxv.len();
    let mut sp = cursor - words as u64 * 8;
    sp &= !15;

    let mut table: Vec<u64> = Vec::with_capacity(words);
    table.push(argv.len() as u64);
    table.extend(&arg_at);
    table.push(0);
    table.extend(&env_at);
    table.push(0);
    for (k, v) in &auxv {
        table.push(*k);
        table.push(*v);
    }
    let mut bytes = alloc::vec![0u8; (top - sp) as usize];
    for (i, w) in table.iter().enumerate() {
        let o = i * 8;
        bytes[o..o + 8].copy_from_slice(&w.to_le_bytes());
    }
    for (at, data) in high {
        let o = (at - sp) as usize;
        bytes[o..o + data.len()].copy_from_slice(&data);
    }
    let mut strings = arg_at;
    strings.extend(env_at);
    Ok(StackImage { sp, bytes, strings })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn word(img: &StackImage, addr: u64) -> u64 {
        let o = (addr - img.sp) as usize;
        u64::from_le_bytes(img.bytes[o..o + 8].try_into().unwrap())
    }

    fn cstr(img: &StackImage, addr: u64) -> &[u8] {
        let o = (addr - img.sp) as usize;
        let end = img.bytes[o..].iter().position(|&b| b == 0).unwrap();
        &img.bytes[o..o + end]
    }

    #[test]
    fn layout_follows_the_sysv_abi() {
        let top = 0x7fff_ffff_f000;
        let argv: [&[u8]; 2] = [b"/bin/lxtest", b"suite"];
        let envp: [&[u8]; 1] = [b"HOME=/"];
        let img =
            build(top, &argv, &envp, &[(at::PAGESZ, 4096), (at::ENTRY, 0x40_1000)], [7; 16], b"/bin/lxtest").unwrap();
        assert_eq!(img.sp % 16, 0, "rsp 16-byte aligned at entry");
        assert_eq!(img.sp + img.bytes.len() as u64, top);
        assert_eq!(word(&img, img.sp), 2, "argc");
        let a0 = word(&img, img.sp + 8);
        assert_eq!(cstr(&img, a0), b"/bin/lxtest");
        assert_eq!(cstr(&img, word(&img, img.sp + 16)), b"suite");
        assert_eq!(word(&img, img.sp + 24), 0, "argv terminator");
        assert_eq!(cstr(&img, word(&img, img.sp + 32)), b"HOME=/");
        assert_eq!(word(&img, img.sp + 40), 0, "envp terminator");
        // auxv
        let mut p = img.sp + 48;
        let mut aux = alloc::collections::BTreeMap::new();
        loop {
            let (k, v) = (word(&img, p), word(&img, p + 8));
            p += 16;
            if k == at::NULL {
                break;
            }
            aux.insert(k, v);
        }
        assert_eq!(aux[&at::PAGESZ], 4096);
        assert_eq!(aux[&at::ENTRY], 0x40_1000);
        let r = aux[&at::RANDOM];
        assert_eq!(r % 16, 0);
        assert_eq!(&img.bytes[(r - img.sp) as usize..][..16], &[7; 16]);
        assert_eq!(cstr(&img, aux[&at::PLATFORM]), b"x86_64");
        assert_eq!(cstr(&img, aux[&at::EXECFN]), b"/bin/lxtest");
        assert!(aux[&at::EXECFN] > aux[&at::RANDOM], "strings above the tables");
        assert!(p <= r, "tables below the string area");
        assert_eq!(img.strings, [a0, word(&img, img.sp + 16), word(&img, img.sp + 32)]);
    }

    #[test]
    fn alignment_holds_for_every_argument_count() {
        for n in 0..6 {
            let args: Vec<&[u8]> = (0..n).map(|_| b"x".as_slice()).collect();
            let img = build(0x10_0000, &args, &[], &[], [0; 16], b"x").unwrap();
            assert_eq!(img.sp % 16, 0);
            assert_eq!(word(&img, img.sp), n as u64);
        }
    }

    #[test]
    fn oversized_arguments_are_refused() {
        let big = alloc::vec![b'a'; MAX_ARG_BYTES];
        assert_eq!(build(0x10_0000, &[&big], &[], &[], [0; 16], b"x"), Err(E2BIG));
    }
}
