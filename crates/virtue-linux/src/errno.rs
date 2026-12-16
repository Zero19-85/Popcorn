//! Linux error numbers (positive; system calls return their negation).

#![allow(missing_docs)]

pub type Errno = i64;

pub const EPERM: Errno = 1;
pub const ENOENT: Errno = 2;
pub const ESRCH: Errno = 3;
pub const EINTR: Errno = 4;
pub const EIO: Errno = 5;
pub const ENXIO: Errno = 6;
pub const E2BIG: Errno = 7;
pub const ENOEXEC: Errno = 8;
pub const EBADF: Errno = 9;
pub const ECHILD: Errno = 10;
pub const EAGAIN: Errno = 11;
pub const ENOMEM: Errno = 12;
pub const EACCES: Errno = 13;
pub const EFAULT: Errno = 14;
pub const EBUSY: Errno = 16;
pub const EEXIST: Errno = 17;
pub const EXDEV: Errno = 18;
pub const ENODEV: Errno = 19;
pub const ENOTDIR: Errno = 20;
pub const EISDIR: Errno = 21;
pub const EINVAL: Errno = 22;
pub const EMFILE: Errno = 24;
pub const ENOTTY: Errno = 25;
pub const ETXTBSY: Errno = 26;
pub const EFBIG: Errno = 27;
pub const ENOSPC: Errno = 28;
pub const ESPIPE: Errno = 29;
pub const EROFS: Errno = 30;
pub const EPIPE: Errno = 32;
pub const ERANGE: Errno = 34;
pub const ENAMETOOLONG: Errno = 36;
pub const ENOSYS: Errno = 38;
pub const ENOTEMPTY: Errno = 39;
pub const ELOOP: Errno = 40;
/// No message of the desired type (Landlock: an empty access set).
pub const ENOMSG: Errno = 42;
pub const ENODATA: Errno = 61;
pub const ETIME: Errno = 62;
pub const ESTALE: Errno = 116;
/// Key rejected.
pub const EKEYREJECTED: Errno = 129;
/// Protocol error.
pub const EPROTO: Errno = 71;
/// Bad message.
pub const EBADMSG: Errno = 74;
pub const EOVERFLOW: Errno = 75;
/// File descriptor in bad state (not a Landlock ruleset).
pub const EBADFD: Errno = 77;
pub const EDEADLK: Errno = 35;
pub const ENOTSOCK: Errno = 88;
pub const EDESTADDRREQ: Errno = 89;
pub const EMSGSIZE: Errno = 90;
pub const EPROTOTYPE: Errno = 91;
pub const ENOPROTOOPT: Errno = 92;
pub const EPROTONOSUPPORT: Errno = 93;
pub const ESOCKTNOSUPPORT: Errno = 94;
pub const EOPNOTSUPP: Errno = 95;
pub const EAFNOSUPPORT: Errno = 97;
pub const EADDRINUSE: Errno = 98;
pub const EADDRNOTAVAIL: Errno = 99;
pub const ENETUNREACH: Errno = 101;
pub const ECONNABORTED: Errno = 103;
pub const ENOBUFS: Errno = 105;
/// Too many references (a socket carried in flight would hold another).
pub const ETOOMANYREFS: Errno = 109;
pub const EISCONN: Errno = 106;
pub const ENOTCONN: Errno = 107;
pub const ECONNREFUSED: Errno = 111;
pub const ECONNRESET: Errno = 104;
pub const ETIMEDOUT: Errno = 110;
pub const EHOSTUNREACH: Errno = 113;
pub const EALREADY: Errno = 114;
pub const EINPROGRESS: Errno = 115;
pub const EOWNERDEAD: Errno = 130;

/// Map an AetherionFS error to an errno.
pub fn from_fs(e: cherub_fs::FsError) -> Errno {
    -e.errno()
}

/// Map a capability-service refusal to an errno.
pub fn from_service(e: cherub_fs::service::ServiceError) -> Errno {
    -e.errno()
}
