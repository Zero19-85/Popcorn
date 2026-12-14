//! Aetherion attestation and anti-cheat primitives (safe Rust, `no_std`).
//!
//! * [`pcr`]: a TPM 2.0-style SHA-256 PCR bank and the measurement log a
//!   verifier replays (kernel image, Ring-3 programs, security invariants,
//!   attestation keys).
//! * [`tpm`]: TPM 2.0 driver over the CRB and FIFO MMIO interfaces (the
//!   frame finds the device through the ACPI `TPM2` table and maps only its
//!   locality-0 window); with no TPM the bank is software only and works
//!   identically.
//! * [`quote`]: nonce-bound quotes signed with the per-boot ML-DSA-65
//!   attestation key, optionally carrying an ML-KEM-768 ciphertext that
//!   gives the verifier a key shared only with the sealed enclave.
//! * [`hid`]: hardware-timestamped input events released to a sealed
//!   enclave in batches signed with its session key.
//! * [`attestor`]: all of the above behind one object (the kernel holds it
//!   in a sleeping mutex).
//! * `service` (feature `service`): the `attest.quote`, `attest.verify` and
//!   `attest.hid_batch` intents.
//!
//! Ring-3 verifiers (`user/linux-test`) use this crate without the
//! `service` feature.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod attestor;
pub mod hid;
pub mod pcr;
pub mod quote;
pub mod security;
#[cfg(feature = "service")]
pub mod service;
pub mod tpm;
mod wire;

pub use attestor::{AttestConfig, AttestError, AttestStats, Attestor, SignedQuote};
pub use security::{IommuKind, SecurityState};
