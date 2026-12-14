//! NT constants: status codes, page protections, allocation types, access
//! masks and file dispositions (the documented values; clean room).

/// `NTSTATUS` values the dispatcher returns.
pub mod status {
    /// Success.
    pub const SUCCESS: u32 = 0;
    /// A wait was satisfied by object `index` (`WAIT_0 + index`).
    pub const WAIT_0: u32 = 0x0000_0000;
    /// A wait acquired abandoned mutant `index` (`ABANDONED_WAIT_0 + index`).
    pub const ABANDONED_WAIT_0: u32 = 0x0000_0080;
    /// A wait timed out.
    pub const TIMEOUT: u32 = 0x0000_0102;
    /// End of file (nothing read).
    pub const END_OF_FILE: u32 = 0xC000_0011;
    /// Generic failure.
    pub const UNSUCCESSFUL: u32 = 0xC000_0001;
    /// Not implemented / not supported here.
    pub const NOT_IMPLEMENTED: u32 = 0xC000_0002;
    /// A user pointer could not be read or written.
    pub const ACCESS_VIOLATION: u32 = 0xC000_0005;
    /// Unknown handle.
    pub const INVALID_HANDLE: u32 = 0xC000_0008;
    /// Bad argument.
    pub const INVALID_PARAMETER: u32 = 0xC000_000D;
    /// Out of memory or address space.
    pub const NO_MEMORY: u32 = 0xC000_0017;
    /// The range is not (all) committed / allocated here.
    pub const CONFLICTING_ADDRESSES: u32 = 0xC000_0018;
    /// Freeing memory that was not allocated.
    pub const MEMORY_NOT_ALLOCATED: u32 = 0xC000_00A0;
    /// The handle's capability does not allow the operation.
    pub const ACCESS_DENIED: u32 = 0xC000_0022;
    /// The handle names another kind of object.
    pub const OBJECT_TYPE_MISMATCH: u32 = 0xC000_0024;
    /// The file name is not valid.
    pub const OBJECT_NAME_INVALID: u32 = 0xC000_0033;
    /// No such file.
    pub const OBJECT_NAME_NOT_FOUND: u32 = 0xC000_0034;
    /// The file exists (`FILE_CREATE`).
    pub const OBJECT_NAME_COLLISION: u32 = 0xC000_0035;
    /// No such directory / unsupported path form.
    pub const OBJECT_PATH_NOT_FOUND: u32 = 0xC000_003A;
    /// A semaphore would exceed its maximum.
    pub const SEMAPHORE_LIMIT_EXCEEDED: u32 = 0xC000_0047;
    /// Releasing a mutant the caller does not own.
    pub const MUTANT_NOT_OWNED: u32 = 0xC000_0046;
    /// The page protection is not allowed (W^X: no writable + executable).
    pub const INVALID_PAGE_PROTECTION: u32 = 0xC000_0045;
    /// Too many handles / imports.
    pub const INSUFFICIENT_RESOURCES: u32 = 0xC000_009A;
    /// No such device / the device is gone.
    pub const DEVICE_NOT_CONNECTED: u32 = 0xC000_009D;
    /// Not supported in this personality (asynchronous I/O, APCs, ...).
    pub const NOT_SUPPORTED: u32 = 0xC000_00BB;
    /// Internal failure (a promoted shim trapped).
    pub const INTERNAL_ERROR: u32 = 0xC000_00E5;
    /// A symbol nothing implements (after Virtue soft-start gave up).
    pub const ENTRYPOINT_NOT_FOUND: u32 = 0xC000_0139;
    /// Dynamic code blocked: a writable + executable mapping was refused.
    pub const DYNAMIC_CODE_BLOCKED: u32 = 0xC000_0604;

    /// Whether `s` is an error (severity 3).
    pub const fn is_error(s: u32) -> bool {
        s >> 30 == 3
    }
}

/// Page protections (`PAGE_*`).
pub mod page {
    #![allow(missing_docs)]
    pub const NOACCESS: u32 = 0x01;
    pub const READONLY: u32 = 0x02;
    pub const READWRITE: u32 = 0x04;
    pub const WRITECOPY: u32 = 0x08;
    pub const EXECUTE: u32 = 0x10;
    pub const EXECUTE_READ: u32 = 0x20;
    pub const EXECUTE_READWRITE: u32 = 0x40;
    pub const EXECUTE_WRITECOPY: u32 = 0x80;
    /// Modifier bits (`PAGE_GUARD`, `PAGE_NOCACHE`, `PAGE_WRITECOMBINE`).
    pub const MODIFIERS: u32 = 0x100 | 0x200 | 0x400;
}

/// Allocation / free types (`MEM_*`).
pub mod mem {
    #![allow(missing_docs)]
    pub const COMMIT: u32 = 0x1000;
    pub const RESERVE: u32 = 0x2000;
    pub const DECOMMIT: u32 = 0x4000;
    pub const RELEASE: u32 = 0x8000;
    pub const TOP_DOWN: u32 = 0x10_0000;
}

/// Access masks.
pub mod access {
    #![allow(missing_docs)]
    pub const DELETE: u32 = 0x0001_0000;
    pub const SYNCHRONIZE: u32 = 0x0010_0000;
    pub const GENERIC_ALL: u32 = 0x1000_0000;
    pub const GENERIC_EXECUTE: u32 = 0x2000_0000;
    pub const GENERIC_WRITE: u32 = 0x4000_0000;
    pub const GENERIC_READ: u32 = 0x8000_0000;
    pub const MAXIMUM_ALLOWED: u32 = 0x0200_0000;
    /// `EVENT_QUERY_STATE` / `SEMAPHORE_QUERY_STATE` / `MUTANT_QUERY_STATE`.
    pub const QUERY_STATE: u32 = 0x0001;
    /// `EVENT_MODIFY_STATE` / `SEMAPHORE_MODIFY_STATE`.
    pub const MODIFY_STATE: u32 = 0x0002;
    pub const FILE_READ_DATA: u32 = 0x0001;
    pub const FILE_WRITE_DATA: u32 = 0x0002;
    pub const FILE_APPEND_DATA: u32 = 0x0004;
    pub const FILE_READ_ATTRIBUTES: u32 = 0x0080;
    pub const FILE_WRITE_ATTRIBUTES: u32 = 0x0100;
}

/// `CreateDisposition` of `NtCreateFile`.
pub mod disposition {
    #![allow(missing_docs)]
    pub const SUPERSEDE: u32 = 0;
    pub const OPEN: u32 = 1;
    pub const CREATE: u32 = 2;
    pub const OPEN_IF: u32 = 3;
    pub const OVERWRITE: u32 = 4;
    pub const OVERWRITE_IF: u32 = 5;
}

/// `IO_STATUS_BLOCK.Information` after `NtCreateFile`.
pub mod info {
    #![allow(missing_docs)]
    pub const SUPERSEDED: u64 = 0;
    pub const OPENED: u64 = 1;
    pub const CREATED: u64 = 2;
    pub const OVERWRITTEN: u64 = 3;
}

/// `NtDuplicateObject` options.
pub mod dup {
    #![allow(missing_docs)]
    pub const CLOSE_SOURCE: u32 = 1;
    pub const SAME_ACCESS: u32 = 2;
}

/// `NtCurrentProcess()`: the pseudo-handle -1.
pub const CURRENT_PROCESS: u64 = u64::MAX;
/// `NtCurrentThread()`: the pseudo-handle -2.
pub const CURRENT_THREAD: u64 = u64::MAX - 1;
/// `FILE_USE_FILE_POINTER_POSITION` as a byte offset.
pub const USE_FILE_POINTER: i64 = -2;
/// `QueryPerformanceFrequency`: 10 MHz (100 ns ticks), as on Windows 10+.
pub const QPC_HZ: u64 = 10_000_000;
/// 100-ns intervals between 1601-01-01 and 1970-01-01 (absolute timeouts).
pub const FILETIME_UNIX_EPOCH: u64 = 116_444_736_000_000_000;
