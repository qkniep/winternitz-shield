// Copyright (c) Quentin Kniep
// SPDX-License-Identifier: MIT

//! Defensive message hardening, security analysis, and educational simulation
//! for Winternitz one-time signature (W-OTS) implementations with missing or
//! buggy checksums.
//!
//! # The vulnerability
//!
//! Standard W-OTS appends a checksum over the message words so that advancing
//! any message chain forward forces at least one checksum chain backward. When
//! an implementation omits (or misimplements) the checksum, an attacker who sees
//! **one** signature can forge a signature on any message whose chain counts are
//! componentwise `>=` the signed ones.
//!
//! # The library
//!
//! Everything here is written against a [`generator::MessageGenerator`] — a
//! source of messages that are valid in *your* context — and a [`scheme::Scheme`]
//! describing the W-OTS parameters under study. Supply a generator and a scheme
//! to harden messages before signing, inspect forgery work, or cross-check
//! scheme parameters with deterministic test vectors:
//!
//! ```
//! use winternitz_shield::generator::Random;
//! use winternitz_shield::scheme::{self, Wots};
//!
//! // Defend: grind candidate messages and keep one with >= 80-bit forgery work.
//! let scheme = Wots::checksumless();
//! let mut random = Random::default();
//! let safe = scheme::harden(&scheme, &mut random, 80.0, 1_000_000, 0);
//! assert!(safe.work >= 80.0 || safe.candidates == 1_000_000);
//!
//! // Inspect any message's forgery work directly.
//! let _w = scheme::message_work(&scheme, &safe.message);
//! ```
//!
//! - [`scheme`] — parameterized W-OTS [`Scheme`]/[`Wots`], work calculation,
//!   [`scheme::harden`] mitigation, reference signing/verification
//!   ([`scheme::SimKeypair`]), and the self-contained ephemeral
//!   [`scheme::run_ephemeral_demo`].
//! - [`generator`] — the [`generator::MessageGenerator`] seam and built-ins.
//! - [`checksum`] — pluggable (buggy or correct) [`checksum::ChecksumModel`]s.
//! - [`analysis`] — the exact distribution of forgery work over messages.
//! - [`estimate`] / [`mod@bench`] — work-to-wall-clock conversion and benchmarking.

pub mod analysis;
pub mod bench;
pub mod checksum;
pub mod estimate;
pub mod generator;
pub mod scheme;

pub use generator::MessageGenerator;
pub use scheme::{
    DemoResult, Direction, Hardened, Scheme, SimKeypair, Wots, digits, harden, message_work,
    run_ephemeral_demo, work,
};
