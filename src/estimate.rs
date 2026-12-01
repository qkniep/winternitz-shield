// Copyright (c) Quentin Kniep
// SPDX-License-Identifier: MIT

//! Turning abstract "work" (log2 of a hash count) into wall-clock estimates, and
//! human-readable formatting shared by the CLI and the chart generator.

use std::time::Duration;

/// A reference hashing rate (hashes per second) for wall-clock estimates.
///
/// Roughly a fast single machine grinding candidate messages. Use [`crate::bench`]
/// to measure the real rate of a given machine and override this.
pub const HASHES_PER_SEC: f64 = 150_000_000.0;

/// Wall-clock time to compute `2^work` hashes at `hashes_per_sec`.
///
/// Saturates to [`Duration::MAX`] rather than overflowing for astronomically
/// large work values.
pub fn work_to_duration(work: f64, hashes_per_sec: f64) -> Duration {
    let secs = 2.0_f64.powf(work - hashes_per_sec.log2());
    if secs.is_finite() && secs <= Duration::MAX.as_secs_f64() {
        Duration::from_secs_f64(secs.max(0.0))
    } else {
        Duration::MAX
    }
}

/// Format a duration with a single human-friendly unit (ns .. years).
pub fn format_duration(d: Duration) -> String {
    format_secs(d.as_secs_f64())
}

/// Format a number of seconds with a single human-friendly unit (ns .. years),
/// falling back to scientific notation past a thousand years.
pub fn format_secs(secs: f64) -> String {
    const MIN: f64 = 60.0;
    const HR: f64 = 3600.0;
    const DAY: f64 = 86_400.0;
    const YR: f64 = DAY * 365.0;
    if secs < 1e-6 {
        format!("{:.0} ns", secs * 1e9)
    } else if secs < 1e-3 {
        format!("{:.0} \u{b5}s", secs * 1e6)
    } else if secs < 1.0 {
        format!("{:.0} ms", secs * 1e3)
    } else if secs < MIN {
        format!("{secs:.1} s")
    } else if secs < HR {
        format!("{:.1} min", secs / MIN)
    } else if secs < DAY {
        format!("{:.1} h", secs / HR)
    } else if secs < YR {
        format!("{:.1} d", secs / DAY)
    } else {
        let y = secs / YR;
        if y < 1000.0 {
            format!("{y:.1} y")
        } else {
            let exp = y.log10().floor();
            format!("{:.1}e{:.0} y", y / 10.0_f64.powf(exp), exp)
        }
    }
}

/// Format a work value as its wall-clock estimate at [`HASHES_PER_SEC`].
pub fn format_work(work: f64) -> String {
    format_secs(2.0_f64.powf(work - HASHES_PER_SEC.log2()))
}
