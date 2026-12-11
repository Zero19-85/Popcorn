//! What the dispatcher needs from its host (the personality): the calling
//! process's authority, its memory, the NT-sync engine, files, GPU lanes,
//! shims and the clock. Everything else (handles, imports, W^X policy,
//! argument decoding, status codes) is the dispatcher's.

use popcorn_agent::ntsync::{NtSync, WaitId};
use popcorn_agent::{AgentId, Registry};
use popcorn_cap::CapId;

/// Why a host operation did not complete.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fail {
    /// It failed with this `NTSTATUS` (returned to the caller).
    Status(u32),
    /// Slow work was requested: the call is replayed once it is done (the
    /// dispatcher must have changed nothing before it: see the crate docs).
    Defer,
    /// The thread must sleep (a queued wait, or a missing symbol): the call
    /// is dispatched again after the wake-up.
    Block,
    /// A shim trapped (fuel, bounds, denied host call: the code is the
    /// popcorn-ext errno). The host decides what happens to the process.
    Trap(i64),
}

impl From<u32> for Fail {
    fn from(s: u32) -> Self {
        Fail::Status(s)
    }
}

/// Result of a host operation.
pub type EnvResult<T> = Result<T, Fail>;

/// The process capability that backs a class of handles: handle
/// capabilities are minted as children of it, so revoking it revokes every
/// handle derived from it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Service {
    /// NT synchronization (`Object::NtSync`): events, semaphores, mutants.
    Sync,
    /// The volume (`Object::Volume`): files.
    Files,
    /// The GPU (`Object::Gpu`): bypass lanes (DXGI present / submit).
    Gpu,
}

/// Memory protection (Linux `PROT_*` bits). Never both WRITE and EXEC.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Prot(pub u32);

impl Prot {
    /// No access.
    pub const NONE: Prot = Prot(0);
    /// Readable.
    pub const READ: u32 = 1;
    /// Writable.
    pub const WRITE: u32 = 2;
    /// Executable.
    pub const EXEC: u32 = 4;

    /// Whether it is writable and executable (never allowed).
    pub fn wx(self) -> bool {
        self.0 & Self::WRITE != 0 && self.0 & Self::EXEC != 0
    }
}

/// How a file is opened.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OpenRequest {
    /// Read access.
    pub read: bool,
    /// Write access.
    pub write: bool,
    /// Create if missing.
    pub create: bool,
    /// Fail if it exists.
    pub exclusive: bool,
    /// Truncate.
    pub truncate: bool,
}

/// An opened file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Opened {
    /// The host's open file id.
    pub file: u64,
    /// The file did not exist before.
    pub created: bool,
}

/// The host side of the dispatcher.
pub trait Env {
    /// How the NT-sync engine names waiters.
    type Waiter: Copy;

    /// The calling process's agent (handle capabilities live in its table).
    fn agent(&self) -> AgentId;
    /// The process's capability for `s` (in its agent's table), if any.
    fn service_cap(&self, s: Service) -> Option<CapId>;
    /// Run `f` on the agent registry.
    fn registry<R>(&mut self, f: impl FnOnce(&mut Registry) -> R) -> R;
    /// The calling thread (a non-zero mutant owner id).
    fn tid(&self) -> u32;
    /// Monotonic nanoseconds (TSC-backed).
    fn now_ns(&self) -> u64;
    /// Wall-clock nanoseconds since the Unix epoch.
    fn realtime_ns(&self) -> u64;

    /// Copy caller memory in (`Fail::Status(ACCESS_VIOLATION)` on a bad range).
    fn read(&mut self, addr: u64, buf: &mut [u8]) -> EnvResult<()>;
    /// Copy into caller memory (validated: never outside the caller's own
    /// writable private memory).
    fn write(&mut self, addr: u64, data: &[u8]) -> EnvResult<()>;

    /// The NT-sync engine, the waiter id of the calling thread and the
    /// process's sync device.
    fn ntsync(&mut self) -> (&mut NtSync<Self::Waiter>, Self::Waiter, u64);
    /// Wake the waiters the engine satisfied (after a state change).
    fn sync_wake(&mut self);
    /// This call's queued wait from before a wake-up, if it is a restart.
    fn sync_pending(&mut self) -> Option<(WaitId, Option<u64>)>;
    /// Sleep on queued wait `id` until a wake-up or `deadline` (monotonic
    /// ns); returns the value to propagate ([`Fail::Block`]).
    fn sync_block(&mut self, id: WaitId, deadline: Option<u64>) -> Fail;

    /// Map `len` bytes of fresh zeroed private memory (`addr` 0: anywhere,
    /// else exactly there). The host enforces W^X too.
    fn vm_map(&mut self, addr: u64, len: u64, prot: Prot) -> EnvResult<u64>;
    /// Change the protection of `[addr, addr+len)`; returns the old
    /// protection of its first page.
    fn vm_protect(&mut self, addr: u64, len: u64, prot: Prot) -> EnvResult<Prot>;
    /// Unmap `[addr, addr+len)`.
    fn vm_unmap(&mut self, addr: u64, len: u64) -> EnvResult<()>;

    /// Open a file (`path` absolute, or relative to the working directory),
    /// with the process's volume authority.
    fn file_open(&mut self, path: &str, req: OpenRequest) -> EnvResult<Opened>;
    /// Read up to `len` bytes at `at` (`None`: the file position) into the
    /// caller's buffer at `buf`; returns the bytes read (0 at end of file).
    /// The position advances only once the copy succeeded.
    fn file_read(&mut self, file: u64, at: Option<u64>, buf: u64, len: usize) -> EnvResult<usize>;
    /// Write `len` bytes from the caller's buffer at `buf` at `at` (`None`:
    /// the file position, advanced).
    fn file_write(&mut self, file: u64, at: Option<u64>, buf: u64, len: usize) -> EnvResult<usize>;
    /// Drop the handle's reference to an open file.
    fn file_close(&mut self, file: u64);
    /// Take a reference to an open file (a duplicated handle).
    fn file_dup(&mut self, file: u64);

    /// A reference to the GPU bypass lane behind the caller's descriptor
    /// `fd` (a `/dev/dri/card0` lane).
    fn lane_attach(&mut self, fd: i32) -> EnvResult<u64>;
    /// Drop a lane reference.
    fn lane_detach(&mut self, lane: u64);
    /// Take a lane reference (a duplicated handle).
    fn lane_dup(&mut self, lane: u64);
    /// Flush rectangle `rect` (x, y, w, h) of framebuffer `fb` through the
    /// lane (one GPU job, no ring round trip).
    fn present(&mut self, lane: u64, fb: u32, rect: [u32; 4]) -> EnvResult<()>;
    /// Serve up to `max` queued entries of the lane's ring (0: all);
    /// returns how many completed.
    fn submit(&mut self, lane: u64, max: u32) -> EnvResult<u64>;

    /// Run shim `shim` with `args` (fuel-metered, sandboxed).
    fn shim(&mut self, shim: u64, args: &[u64]) -> EnvResult<u64>;
    /// A handle operation was refused by its capability (audit; the Borg
    /// stability check counts these).
    fn denied(&mut self, handle: u64, status: u32);
}
