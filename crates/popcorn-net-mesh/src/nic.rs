//! The NIC driver interface the mesh runs on.
//!
//! A [`NicDriver`] owns one Ethernet function and its IOMMU-confined DMA
//! memory. The mesh posts the slots of a NIC's receive area (shared memory
//! mapped rw- into the device's domain) and the device writes each frame at
//! [`lane::RX_FRAME`] inside its slot, where the lane client reads it
//! (zero-copy). Transmit is copy-once: [`NicDriver::send`] copies the exact
//! bytes the policy judged into a driver-owned DMA buffer before the
//! descriptor is published. Every driver keeps fixed per-descriptor tables
//! sized at init, so its heap footprint never depends on completion order.
//!
//! Implementations: [`VirtioNet`](crate::virtio_net::VirtioNet) (QEMU) and
//! [`Rtl8125`](crate::rtl8125::Rtl8125) (Realtek RTL8125 2.5GbE).
//!
//! [`lane::RX_FRAME`]: crate::lane::RX_FRAME

use alloc::vec::Vec;

use crate::{Dma, NetError};

/// Driver counters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DriverStats {
    /// Frames handed to the device.
    pub tx_frames: u64,
    /// Bytes handed to the device.
    pub tx_bytes: u64,
    /// Frames received.
    pub rx_frames: u64,
    /// Bytes received.
    pub rx_bytes: u64,
    /// Bogus, runt or errored completions refused.
    pub bad: u64,
    /// Sends refused for lack of a transmit buffer.
    pub tx_full: u64,
}

/// A completed receive slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RxDone {
    /// The token it was posted with.
    pub token: u64,
    /// Ethernet frame bytes at `RX_FRAME` (0: runt, errored or malformed).
    pub len: usize,
}

/// Physical link state.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Link {
    /// Carrier present.
    pub up: bool,
    /// Negotiated speed in Mbit/s (0: unknown or not reported).
    pub mbps: u32,
    /// Full duplex.
    pub full_duplex: bool,
}

impl core::fmt::Display for Link {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match (self.up, self.mbps) {
            (false, _) => f.write_str("link down"),
            (true, 0) => f.write_str("link up"),
            (true, m) => write!(f, "link up {} Mbps {} duplex", m, if self.full_duplex { "full" } else { "half" }),
        }
    }
}

/// An Ethernet function the mesh can drive.
pub trait NicDriver {
    /// The device's DMA memory.
    type Dma: Dma;
    /// Short device name for logs ("virtio-net", "rtl8125").
    fn kind(&self) -> &'static str;
    /// The MAC address.
    fn mac(&self) -> [u8; 6];
    /// CPU vectors of the receive / transmit interrupts, if routed (one
    /// shared vector appears twice).
    fn irq_vectors(&self) -> [Option<u8>; 2];
    /// Counters.
    fn stats(&self) -> DriverStats;
    /// How many receive slots may be posted at once.
    fn rx_capacity(&self) -> usize;
    /// Receive slots posted and not completed.
    fn rx_posted(&self) -> usize;
    /// The DMA memory (diagnostics: the IOMMU domain).
    fn dma(&self) -> &Self::Dma;
    /// The DMA memory, mutably (to allocate and map shared areas).
    fn dma_mut(&mut self) -> &mut Self::Dma;
    /// Post the receive slot of `len` bytes at `slot_iova`, tagged `token`:
    /// the device writes the frame at `slot_iova + RX_FRAME`.
    fn post_slot(&mut self, slot_iova: u64, len: u32, token: u64) -> Result<(), NetError>;
    /// Completed receive slots, in completion order. A completion the
    /// driver cannot match to a posted slot is counted and dropped; an
    /// errored or runt one is reported with length 0 (the caller re-posts).
    fn poll_rx(&mut self) -> Vec<RxDone>;
    /// Reclaim transmit buffers the device has finished with; returns how many.
    fn poll_tx(&mut self) -> usize;
    /// Copy `frame` (a whole Ethernet frame, no FCS) into a transmit buffer
    /// and hand it to the device.
    fn send(&mut self, frame: &[u8]) -> Result<(), NetError>;
    /// The physical link, read from the device now.
    fn link(&self) -> Link;
    /// Stop all device DMA (reset); the device reaches no posted slot
    /// afterwards. Idempotent.
    fn quiesce(&mut self);
}
