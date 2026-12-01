// Copyright (c) Quentin Kniep
// SPDX-License-Identifier: MIT

//! Exact distribution of the forgery work `W = sum_i log2(256 / (s_i + 1))` over
//! messages, computed analytically rather than by sampling.
//!
//! Each of the 32 digits is uniform in `[0, 255]`, so its work term `log2(256/k)`
//! (with `k = s_i + 1` uniform in `1..=256`) is i.i.d.; the distribution of their
//! sum is the 32-fold convolution of the per-digit distribution. Convolving on a
//! fine grid resolves the far tails the mitigation needs (probabilities down to
//! ~1e-13) and makes every result deterministic — unlike Monte-Carlo sampling,
//! which never sees those tails.

/// Work-grid resolution, in bits.
pub const DX: f64 = 0.01;
/// Number of grid bins; covers `W` in `[0, 160)` bits (~14 sigma above the mean).
pub const NB: usize = 16_000;
/// Base-256 words in a 256-bit message hash.
pub const WORDS: usize = 32;

/// The distribution of forgery work `W` over uniformly random messages.
pub struct Distribution {
    cdf: Vec<f64>,
    surv: Vec<f64>,
}

impl Distribution {
    /// Compute the exact work distribution by convolving the 32 per-digit terms.
    pub fn compute() -> Self {
        // Distribution of the sum of WORDS i.i.d. per-digit work terms.
        let a = nfold_convolution(&digit_pmf(), WORDS);

        let mut cdf = vec![0.0; a.len()];
        let mut acc = 0.0;
        for (c, &p) in cdf.iter_mut().zip(&a) {
            acc += p;
            *c = acc;
        }
        // sum the survival function from the top so its tiny tail stays accurate.
        let mut surv = vec![0.0; a.len()];
        let mut s = 0.0;
        for i in (0..a.len()).rev() {
            s += a[i];
            surv[i] = s;
        }
        Self { cdf, surv }
    }

    /// Smallest work value whose CDF reaches `q` (i.e. the `q`-quantile of `W`).
    pub fn quantile(&self, q: f64) -> f64 {
        for (i, &c) in self.cdf.iter().enumerate() {
            if c >= q {
                return i as f64 * DX;
            }
        }
        (self.cdf.len() - 1) as f64 * DX
    }

    /// `P(W <= w)`: the fraction of messages forgeable within work `w`.
    pub fn cdf_at(&self, w: f64) -> f64 {
        if w < 0.0 {
            return 0.0;
        }
        self.cdf[((w / DX) as usize).min(self.cdf.len() - 1)]
    }

    /// `P(W >= w)`.
    pub fn surv_at(&self, w: f64) -> f64 {
        if w <= 0.0 {
            return 1.0;
        }
        self.surv[((w / DX) as usize).min(self.surv.len() - 1)]
    }

    /// Security level (work bits) reached at percentile `p` after grinding `m`
    /// candidate messages and keeping the hardest.
    ///
    /// The achieved level is the max of `m` i.i.d. draws, so `P(max <= w) =
    /// F(w)^m`; solving `F(w)^m = p` gives the threshold `surv(w) = 1 - p^(1/m)`.
    pub fn level_for(&self, m: f64, p: f64) -> f64 {
        let target = -((p.ln() / m).exp_m1()); // 1 - p^(1/m), accurate for tiny values
        for (i, &s) in self.surv.iter().enumerate() {
            if s <= target {
                return i as f64 * DX;
            }
        }
        (self.surv.len() - 1) as f64 * DX
    }

    /// Median number of candidate messages to grind to reach security level `sec`
    /// at percentile `p` (`F^m = p  =>  m = ln p / ln F`).
    pub fn msgs_for_level(&self, sec: f64, p: f64) -> f64 {
        let f = 1.0 - self.surv_at(sec);
        p.ln() / f.ln()
    }
}

/// Probability mass of a single base-256 word's work term on the `DX` grid.
fn digit_pmf() -> Vec<f64> {
    let mut p = vec![0.0; (8.0 / DX) as usize + 1];
    for k in 1..=256 {
        // s = 256 - k, work = log2(256 / k) = 8 - log2(k), each k equally likely.
        let x = 8.0 - (k as f64).log2();
        let idx = (x / DX).round() as usize;
        p[idx] += 1.0 / 256.0;
    }
    p
}

/// Discrete convolution `a * b`, truncated to `NB` bins (mass past 160 bits is
/// negligible: ~14 sigma above the mean).
fn conv(a: &[f64], b: &[f64]) -> Vec<f64> {
    let len = (a.len() + b.len()).saturating_sub(1).min(NB);
    let mut c = vec![0.0; len];
    for (i, &ai) in a.iter().enumerate().take(len) {
        if ai == 0.0 {
            continue;
        }
        let jmax = (len - i).min(b.len());
        for (j, &bj) in b.iter().enumerate().take(jmax) {
            c[i + j] += ai * bj;
        }
    }
    c
}

/// The `n`-fold self-convolution of `base` — the pmf of a sum of `n` i.i.d. terms —
/// via exponentiation by squaring over [`conv`]. Correct for any `n >= 1`, not just
/// powers of two (the naive `for _ in 0..n.ilog2() { a = conv(&a, &a); }` silently
/// computes the `2^floor(log2 n)`-fold convolution instead).
fn nfold_convolution(base: &[f64], n: usize) -> Vec<f64> {
    assert!(n >= 1, "need at least one term");
    let mut result: Option<Vec<f64>> = None;
    let mut power = base.to_vec(); // base^(2^k) for the current bit
    let mut e = n;
    while e > 0 {
        if e & 1 == 1 {
            result = Some(match result {
                None => power.clone(),
                Some(r) => conv(&r, &power),
            });
        }
        e >>= 1;
        if e > 0 {
            power = conv(&power, &power);
        }
    }
    result.expect("n >= 1 guarantees a result")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mass_and_mean(pmf: &[f64]) -> (f64, f64) {
        let mass: f64 = pmf.iter().sum();
        let mean: f64 = pmf
            .iter()
            .enumerate()
            .map(|(i, &p)| i as f64 * DX * p)
            .sum();
        (mass, mean)
    }

    #[test]
    fn nfold_correct_for_non_power_of_two() {
        // The footgun case: n = 3 is not a power of two. The sum of 3 i.i.d. terms
        // must preserve total mass and have mean = 3x the single-term mean.
        let base = digit_pmf();
        let (_, single_mean) = mass_and_mean(&base);
        let (mass, mean) = mass_and_mean(&nfold_convolution(&base, 3));
        assert!((mass - 1.0).abs() < 1e-9, "mass = {mass}");
        assert!(
            (mean - 3.0 * single_mean).abs() < 1e-3,
            "mean = {mean}, expected {}",
            3.0 * single_mean
        );
    }

    #[test]
    fn nfold_matches_repeated_squaring_at_power_of_two() {
        // For a power of two, the binary method must equal naive repeated squaring.
        let base = digit_pmf();
        let mut squared = base.clone();
        for _ in 0..3 {
            squared = conv(&squared, &squared); // 2^3 = 8-fold
        }
        let binary = nfold_convolution(&base, 8);
        assert_eq!(binary.len(), squared.len());
        for (x, y) in binary.iter().zip(&squared) {
            assert!((x - y).abs() < 1e-12);
        }
    }
}
