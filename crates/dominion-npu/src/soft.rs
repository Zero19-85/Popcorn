//! A software accelerator with a modelled clock: the simulated NPU under
//! QEMU, and any device in host tests.
//!
//! Operations are computed when they start (in software, on the caller's
//! thread); the device reports them done at `start + cost`, where the cost
//! follows from its throughput (`macs_per_us`, plus a fixed setup time), so
//! deadlines and queueing behave as on a device with its own clock.

use alloc::string::String;
use alloc::vec::Vec;

use crate::{AccelError, Accelerator, DeviceKind, JobId, Op, Operands, TensorMemory, check_operands, gemv};

/// A software device.
#[derive(Debug)]
pub struct SoftDevice {
    kind: DeviceKind,
    name: String,
    macs_per_us: u64,
    setup_us: u64,
    slots: usize,
    present: bool,
    /// Running jobs: (finish time, job, result).
    running: Vec<(u64, JobId, Result<u64, AccelError>)>,
    /// Fail the next start (tests).
    pub fail_next: bool,
    /// Jobs started.
    pub started: u64,
}

impl SoftDevice {
    /// A device of `kind` computing `macs_per_us` multiply-accumulates per
    /// microsecond after `setup_us`, running `slots` jobs at once. Only
    /// `present` devices take [`Op::Present`].
    pub fn new(kind: DeviceKind, name: &str, macs_per_us: u64, setup_us: u64, slots: usize, present: bool) -> Self {
        Self {
            kind,
            name: name.into(),
            macs_per_us: macs_per_us.max(1),
            setup_us,
            slots: slots.max(1),
            present,
            running: Vec::new(),
            fail_next: false,
            started: 0,
        }
    }

    /// The simulated NPU the kernel runs under QEMU: 4096 MACs/us, 20 us
    /// setup, two engines, no presentation.
    pub fn npu() -> Self {
        Self::new(DeviceKind::Npu, "soft-npu", 4096, 20, 2, false)
    }
}

impl<M: TensorMemory> Accelerator<M> for SoftDevice {
    fn kind(&self) -> DeviceKind {
        self.kind
    }

    fn name(&self) -> &str {
        &self.name
    }

    fn cost_us(&self, op: &Op) -> Option<u64> {
        match op {
            Op::Gemv { .. } => Some(self.setup_us + op.macs().div_ceil(self.macs_per_us)),
            Op::Present { rect: (_, _, w, h), .. } if self.present => {
                Some(self.setup_us + (u64::from(*w) * u64::from(*h)).div_ceil(self.macs_per_us))
            }
            Op::Present { .. } => None,
        }
        .map(|c| c.max(1))
    }

    fn slots(&self) -> usize {
        self.slots
    }

    fn start(&mut self, job: JobId, op: &Op, operands: &Operands<M>, now_us: u64) -> Result<(), AccelError> {
        if self.running.len() >= self.slots {
            return Err(AccelError::Device);
        }
        let cost = <Self as Accelerator<M>>::cost_us(self, op).ok_or(AccelError::Unsupported)?;
        check_operands(op, operands)?;
        if core::mem::take(&mut self.fail_next) {
            return Err(AccelError::Device);
        }
        let result = match *op {
            Op::Gemv { rows, cols } => gemv(rows, cols, operands),
            Op::Present { .. } => Ok(0),
        };
        self.started += 1;
        self.running.push((now_us + cost, job, result));
        Ok(())
    }

    fn poll(&mut self, now_us: u64) -> Option<(JobId, Result<u64, AccelError>)> {
        let i =
            self.running.iter().enumerate().filter(|(_, r)| r.0 <= now_us).min_by_key(|(_, r)| r.0).map(|(i, _)| i)?;
        let (_, job, result) = self.running.swap_remove(i);
        Some((job, result))
    }

    fn next_event(&self) -> Option<u64> {
        self.running.iter().map(|r| r.0).min()
    }

    fn running(&self) -> usize {
        self.running.len()
    }
}
