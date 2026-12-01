// Copyright (c) Quentin Kniep
// SPDX-License-Identifier: MIT

//! Measure this machine's candidate-hashing throughput.
//!
//! The attacker's (and defender's) inner loop is one `keccak256` per candidate
//! message, so the rate of [`crate::scheme::digits`] across all cores is what
//! turns a work value into a wall-clock estimate. Use the measured rate to
//! override [`crate::estimate::HASHES_PER_SEC`].

use std::time::Instant;

use rayon::prelude::*;

use crate::generator::counter_message;
use crate::scheme;

/// Hash `samples` candidate messages across all Rayon threads and return the
/// achieved rate in hashes per second.
pub fn hashes_per_sec(samples: u64) -> f64 {
    let start = Instant::now();
    // sum a byte of each digest so the work can't be optimized away.
    let sink: u64 = (0..samples)
        .into_par_iter()
        .map(|i| scheme::digits(&counter_message(i))[0] as u64)
        .sum();
    std::hint::black_box(sink);
    let elapsed = start.elapsed().as_secs_f64();
    samples as f64 / elapsed
}
