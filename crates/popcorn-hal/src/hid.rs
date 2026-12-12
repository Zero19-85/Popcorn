//! Hardware input sources and their timestamping.
//!
//! An input driver produces [`RawInput`] reports; the kernel stamps each
//! with the CPU's timestamp counter *as the hardware delivers it*
//! ([`Stamper`]) and hands the resulting `popcorn_attest::hid::HidEvent`s to
//! the attestor, which releases them to a sealed enclave only in signed
//! batches. TSCs of different CPUs can differ slightly, so the stamper
//! never lets time run backwards (it clamps and counts).
//!
//! [`SimulatedHid`] is the hardware source under QEMU: a deterministic
//! player on a keyboard (WASD + space), a mouse (motion, left button) and a
//! controller (left stick), a few reports per poll.

use alloc::vec::Vec;

pub use popcorn_attest::hid::{Device, HidEvent, Kind};

/// Linux input codes used by the simulated player.
pub mod code {
    /// `KEY_W`.
    pub const KEY_W: u16 = 17;
    /// `KEY_A`.
    pub const KEY_A: u16 = 30;
    /// `KEY_S`.
    pub const KEY_S: u16 = 31;
    /// `KEY_D`.
    pub const KEY_D: u16 = 32;
    /// `KEY_SPACE`.
    pub const KEY_SPACE: u16 = 57;
    /// `BTN_LEFT`.
    pub const BTN_LEFT: u16 = 0x110;
    /// `REL_X`.
    pub const REL_X: u16 = 0;
    /// `REL_Y`.
    pub const REL_Y: u16 = 1;
    /// `ABS_X`.
    pub const ABS_X: u16 = 0;
    /// `ABS_Y`.
    pub const ABS_Y: u16 = 1;
}

/// One report from an input device, before timestamping.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RawInput {
    /// Device class.
    pub device: Device,
    /// Event type.
    pub kind: Kind,
    /// Code.
    pub code: u16,
    /// Value.
    pub value: i32,
}

/// A hardware input device.
pub trait HidSource {
    /// Name for the boot log.
    fn name(&self) -> &'static str;
    /// Reports that arrived since the last poll.
    fn poll(&mut self, out: &mut Vec<RawInput>);
    /// Reports with the TSC at which each arrived. Sources that queue
    /// input as the hardware delivers it (USB) override this to report
    /// arrival times; the default reads [`poll`](Self::poll) at `now`.
    fn poll_timed(&mut self, now: u64, out: &mut Vec<(RawInput, u64)>) {
        let mut raw = Vec::new();
        self.poll(&mut raw);
        out.extend(raw.into_iter().map(|r| (r, now)));
    }
}

/// Stamps raw input with the timestamp counter, monotonically.
#[derive(Clone, Copy, Debug, Default)]
pub struct Stamper {
    last: u64,
    /// Events stamped.
    pub stamped: u64,
    /// Events whose TSC was behind the previous one (clamped).
    pub clamped: u64,
}

impl Stamper {
    /// Stamp `raw`, read at TSC `tsc`.
    pub fn stamp(&mut self, raw: RawInput, tsc: u64) -> HidEvent {
        let t = self.tick(tsc);
        HidEvent { tsc: t, device: raw.device, kind: raw.kind, code: raw.code, value: raw.value }
    }

    /// The monotonic stamp for a reading of TSC `tsc` (never behind the
    /// previous one). The same clock stamps HID events and streamed frames
    /// (popcorn-net-mesh), so their timestamps are comparable.
    pub fn tick(&mut self, tsc: u64) -> u64 {
        let t = if tsc < self.last {
            self.clamped += 1;
            self.last
        } else {
            tsc
        };
        self.last = t;
        self.stamped += 1;
        t
    }
}

/// A deterministic player: the simulated hardware HID source.
#[derive(Clone, Debug, Default)]
pub struct SimulatedHid {
    tick: u64,
}

impl SimulatedHid {
    /// A fresh player.
    pub const fn new() -> Self {
        Self { tick: 0 }
    }

    /// Polls so far.
    pub fn ticks(&self) -> u64 {
        self.tick
    }
}

impl HidSource for SimulatedHid {
    fn name(&self) -> &'static str {
        "simulated keyboard + mouse + controller"
    }

    fn poll(&mut self, out: &mut Vec<RawInput>) {
        use code::*;
        let t = self.tick;
        self.tick += 1;
        let key =
            |code, down: bool| RawInput { device: Device::Keyboard, kind: Kind::Key, code, value: i32::from(down) };
        // Keyboard: walk a WASD square, jump every 8th step.
        let keys = [KEY_W, KEY_D, KEY_S, KEY_A];
        let k = keys[(t / 2 % 4) as usize];
        out.push(key(k, t % 2 == 0));
        if t % 8 == 7 {
            out.push(key(KEY_SPACE, true));
            out.push(key(KEY_SPACE, false));
        }
        // Mouse: a slow circle-ish sweep, click every 16th step.
        let dx = [3, 2, 0, -2, -3, -2, 0, 2][(t % 8) as usize];
        let dy = [0, 2, 3, 2, 0, -2, -3, -2][(t % 8) as usize];
        out.push(RawInput { device: Device::Mouse, kind: Kind::Rel, code: REL_X, value: dx });
        out.push(RawInput { device: Device::Mouse, kind: Kind::Rel, code: REL_Y, value: dy });
        if t % 16 == 15 {
            out.push(RawInput { device: Device::Mouse, kind: Kind::Key, code: BTN_LEFT, value: 1 });
            out.push(RawInput { device: Device::Mouse, kind: Kind::Key, code: BTN_LEFT, value: 0 });
        }
        // Controller: left stick sweep (every 4th step).
        if t % 4 == 0 {
            let v = ((t / 4 % 64) as i32 - 32) * 1024;
            out.push(RawInput { device: Device::Gamepad, kind: Kind::Abs, code: ABS_X, value: v });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn simulated_player_is_deterministic_and_stamped_monotonically() {
        let (mut a, mut b) = (SimulatedHid::new(), SimulatedHid::new());
        let (mut ra, mut rb) = (Vec::new(), Vec::new());
        for _ in 0..32 {
            a.poll(&mut ra);
            b.poll(&mut rb);
        }
        assert_eq!(ra, rb);
        assert!(ra.iter().any(|r| r.device == Device::Keyboard && r.code == code::KEY_SPACE));
        assert!(ra.iter().any(|r| r.device == Device::Mouse && r.kind == Kind::Key));
        assert!(ra.iter().any(|r| r.device == Device::Gamepad));
        let mut s = Stamper::default();
        let tscs = [100, 120, 110, 130];
        let ev: Vec<HidEvent> = ra.iter().zip(tscs).map(|(r, t)| s.stamp(*r, t)).collect();
        assert_eq!(ev.iter().map(|e| e.tsc).collect::<Vec<_>>(), [100, 120, 120, 130]);
        assert_eq!((s.stamped, s.clamped), (4, 1));
    }
}
