//! Aetherion accelerators (safe Rust only, host-tested).
//!
//! CPU, GPU and NPU work goes through **one deadline scheduler**
//! ([`unified::Unified`]): every job names an operation, its operands and an
//! absolute deadline, and is charged to its agent's `AccelMicros` budget.
//! Devices are hidden behind the device-agnostic [`Accelerator`] trait:
//!
//! * [`soft::SoftDevice`]: a software device with a modelled clock. It is
//!   the simulated **NPU** under QEMU (operations computed in software,
//!   completion at `start + cost` of the device's own throughput) and the
//!   model for host tests of any kind.
//! * The kernel adds a CPU executor (operations run on the scheduler's own
//!   kernel thread, which carries the earliest deadline as its scheduler
//!   urgency) and a GPU device (2D presentation through the KMS core).
//!
//! Operations ([`Op`]) are device-neutral where they can be: an int8 GEMV
//! (`y = W x`, the core of attention / MLP inference over a KV cache) runs on
//! the CPU or the NPU, whichever meets the deadline cheapest; presentation
//! runs on the GPU only.
//!
//! Operand memory is shared memory seen as 64-bit atomic words
//! ([`TensorMemory`]): the kernel passes `SharedMemory` (e.g. a pinned KV
//! allocation of dominion-kv), tests pass plain vectors.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod soft;
pub mod unified;

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt;
use core::sync::atomic::{AtomicU64, Ordering};

pub use soft::SoftDevice;
pub use unified::{Budgets, Finished, Request, Unified, UnifiedStats};

/// Device class.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DeviceKind {
    /// A neural processing unit (most efficient for tensor operations).
    Npu,
    /// A GPU.
    Gpu,
    /// The CPU (the fallback for everything it can do).
    Cpu,
}

impl DeviceKind {
    /// Short name.
    pub const fn name(self) -> &'static str {
        match self {
            DeviceKind::Npu => "npu",
            DeviceKind::Gpu => "gpu",
            DeviceKind::Cpu => "cpu",
        }
    }
}

/// Job identity (never reused).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct JobId(pub u64);

/// What a job does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op {
    /// `y[r] = sum_c W[r][c] * x[c]`: int8 weights (`rows x cols`, row major,
    /// operand `a`), int8 input (`cols`, operand `b`), i32 output (`rows`,
    /// operand `out`). The result value is the wrapping sum of `y`.
    Gemv {
        /// Rows of `W` (and of `y`).
        rows: u32,
        /// Columns of `W` (and of `x`).
        cols: u32,
    },
    /// Present a rectangle of a framebuffer (GPU only; no operands).
    Present {
        /// Framebuffer id.
        fb: u32,
        /// `(x, y, width, height)`.
        rect: (u32, u32, u32, u32),
    },
}

impl Op {
    /// Multiply-accumulates of a GEMV (0 for other operations).
    pub fn macs(&self) -> u64 {
        match *self {
            Op::Gemv { rows, cols } => u64::from(rows) * u64::from(cols),
            Op::Present { .. } => 0,
        }
    }
}

/// Memory an operation reads or writes: shared, seen as atomic words.
pub trait TensorMemory: Clone + Send + Sync + 'static {
    /// The words (`8 * len` bytes, little endian).
    fn words(&self) -> &[AtomicU64];
}

/// Plain heap memory (tests, and kernel scratch buffers).
#[derive(Clone, Debug)]
pub struct HeapTensor(Arc<Vec<AtomicU64>>);

impl HeapTensor {
    /// `bytes` zeroed bytes (rounded up to whole words).
    pub fn zeroed(bytes: usize) -> Self {
        Self(Arc::new((0..bytes.div_ceil(8)).map(|_| AtomicU64::new(0)).collect()))
    }
}

impl TensorMemory for HeapTensor {
    fn words(&self) -> &[AtomicU64] {
        &self.0
    }
}

/// Operands of a job.
#[derive(Clone, Debug)]
pub struct Operands<M> {
    /// First input (GEMV: the weights).
    pub a: Option<M>,
    /// Second input (GEMV: the vector).
    pub b: Option<M>,
    /// Output.
    pub out: Option<M>,
}

impl<M> Operands<M> {
    /// No operands.
    pub const NONE: Operands<M> = Operands { a: None, b: None, out: None };
}

/// Accelerator failures.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AccelError {
    /// The operation or its operands do not fit (sizes, missing operand).
    Invalid,
    /// No device can run the operation.
    Unsupported,
    /// No device can finish it by its deadline (the earliest estimated
    /// finish is given).
    Infeasible {
        /// Earliest finish any device could manage, in microseconds.
        earliest_us: u64,
    },
    /// The agent's accelerator budget does not cover the estimated cost.
    Budget,
    /// The device failed the job.
    Device,
    /// Not the job's owner, or no such job.
    NoSuchJob,
}

impl AccelError {
    /// Stable code for audit records.
    pub const fn code(self) -> u64 {
        match self {
            AccelError::Invalid => 1,
            AccelError::Unsupported => 2,
            AccelError::Infeasible { .. } => 3,
            AccelError::Budget => 4,
            AccelError::Device => 5,
            AccelError::NoSuchJob => 6,
        }
    }
}

impl fmt::Display for AccelError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AccelError::Infeasible { earliest_us } => {
                write!(f, "deadline infeasible (earliest finish {} us)", earliest_us)
            }
            e => write!(f, "{:?}", e),
        }
    }
}

/// A device under the unified scheduler.
pub trait Accelerator<M: TensorMemory>: Send {
    /// Its class.
    fn kind(&self) -> DeviceKind;
    /// Name (report).
    fn name(&self) -> &str;
    /// Estimated microseconds `op` takes here (at least 1), or `None` if the
    /// device cannot run it.
    fn cost_us(&self, op: &Op) -> Option<u64>;
    /// Jobs it runs at once (at least 1).
    fn slots(&self) -> usize;
    /// Start `job` at `now_us`. The device holds the operands until it
    /// reports the job through [`poll`](Self::poll).
    fn start(&mut self, job: JobId, op: &Op, operands: &Operands<M>, now_us: u64) -> Result<(), AccelError>;
    /// A job that has finished by `now_us`, with its result value.
    fn poll(&mut self, now_us: u64) -> Option<(JobId, Result<u64, AccelError>)>;
    /// When the next running job finishes, if the device knows.
    fn next_event(&self) -> Option<u64>;
    /// Jobs running now.
    fn running(&self) -> usize;
}

/// Byte `i` of `m`.
fn byte(m: &[AtomicU64], i: usize) -> u8 {
    m.get(i / 8).map_or(0, |w| (w.load(Ordering::Relaxed) >> (8 * (i % 8))) as u8)
}

/// Check the operands of `op` (sizes and presence).
pub fn check_operands<M: TensorMemory>(op: &Op, o: &Operands<M>) -> Result<(), AccelError> {
    match *op {
        Op::Gemv { rows, cols } => {
            let (r, c) = (rows as usize, cols as usize);
            if r == 0 || c == 0 || r > 1 << 16 || c > 1 << 16 {
                return Err(AccelError::Invalid);
            }
            let (a, b, out) = match (&o.a, &o.b, &o.out) {
                (Some(a), Some(b), Some(out)) => (a, b, out),
                _ => return Err(AccelError::Invalid),
            };
            let fits = |m: &M, bytes: usize| m.words().len() * 8 >= bytes;
            if fits(a, r * c) && fits(b, c) && fits(out, r * 4) { Ok(()) } else { Err(AccelError::Invalid) }
        }
        Op::Present { rect: (_, _, w, h), .. } => {
            if w == 0 || h == 0 || o.a.is_some() || o.b.is_some() || o.out.is_some() {
                Err(AccelError::Invalid)
            } else {
                Ok(())
            }
        }
    }
}

/// Run an int8 GEMV in software (the CPU executor and the software NPU):
/// writes `y` and returns the wrapping sum of its elements.
pub fn gemv<M: TensorMemory>(rows: u32, cols: u32, o: &Operands<M>) -> Result<u64, AccelError> {
    let (Some(a), Some(b), Some(out)) = (&o.a, &o.b, &o.out) else { return Err(AccelError::Invalid) };
    let (w, x, y) = (a.words(), b.words(), out.words());
    let (rows, cols) = (rows as usize, cols as usize);
    let xs: Vec<i32> = (0..cols).map(|c| i32::from(byte(x, c) as i8)).collect();
    let mut sum = 0u64;
    for r in 0..rows {
        let base = r * cols;
        let acc = (0..cols).fold(0i32, |acc, c| acc.wrapping_add(i32::from(byte(w, base + c) as i8) * xs[c]));
        sum = sum.wrapping_add(acc as u32 as u64);
        let word = y.get(r / 2).ok_or(AccelError::Invalid)?;
        let shift = 32 * (r % 2);
        let mask = 0xFFFF_FFFFu64 << shift;
        let v = u64::from(acc as u32) << shift;
        // One writer per output word (this job): clear, then set.
        word.fetch_and(!mask, Ordering::Relaxed);
        word.fetch_or(v, Ordering::Relaxed);
    }
    Ok(sum)
}

/// Write `data` into `m` from byte 0 (helper for tests and kernel callers).
pub fn fill<M: TensorMemory>(m: &M, data: &[u8]) {
    for (i, chunk) in data.chunks(8).enumerate() {
        if let Some(w) = m.words().get(i) {
            let mut b = [0u8; 8];
            b[..chunk.len()].copy_from_slice(chunk);
            w.store(u64::from_le_bytes(b), Ordering::Relaxed);
        }
    }
}

/// Element `i` of an i32 output.
pub fn out_i32<M: TensorMemory>(m: &M, i: usize) -> i32 {
    m.words().get(i / 2).map_or(0, |w| (w.load(Ordering::Relaxed) >> (32 * (i % 2))) as u32 as i32)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gemv_matches_a_scalar_reference() {
        let (rows, cols) = (5u32, 7u32);
        let w: Vec<u8> = (0..rows * cols).map(|i| (i * 37 % 251) as u8).collect();
        let x: Vec<u8> = (0..cols).map(|i| (200 + i * 13) as u8).collect();
        let o = Operands {
            a: Some(HeapTensor::zeroed(w.len())),
            b: Some(HeapTensor::zeroed(x.len())),
            out: Some(HeapTensor::zeroed(rows as usize * 4)),
        };
        fill(o.a.as_ref().unwrap(), &w);
        fill(o.b.as_ref().unwrap(), &x);
        assert_eq!(check_operands(&Op::Gemv { rows, cols }, &o), Ok(()));
        let sum = gemv(rows, cols, &o).unwrap();
        let mut want_sum = 0u64;
        for r in 0..rows as usize {
            let y: i32 =
                (0..cols as usize).map(|c| i32::from(w[r * cols as usize + c] as i8) * i32::from(x[c] as i8)).sum();
            assert_eq!(out_i32(o.out.as_ref().unwrap(), r), y, "row {}", r);
            want_sum = want_sum.wrapping_add(y as u32 as u64);
        }
        assert_eq!(sum, want_sum);
        let short = Operands { out: Some(HeapTensor::zeroed(4)), ..o.clone() };
        assert_eq!(check_operands(&Op::Gemv { rows, cols }, &short), Err(AccelError::Invalid), "output too small");
        assert_eq!(check_operands(&Op::Gemv { rows: 0, cols }, &o), Err(AccelError::Invalid));
        assert_eq!(check_operands(&Op::Present { fb: 1, rect: (0, 0, 8, 8) }, &o), Err(AccelError::Invalid));
        assert_eq!(check_operands::<HeapTensor>(&Op::Present { fb: 1, rect: (0, 0, 8, 8) }, &Operands::NONE), Ok(()));
    }
}
