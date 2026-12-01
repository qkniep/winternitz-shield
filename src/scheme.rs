// Copyright (c) Quentin Kniep
// SPDX-License-Identifier: MIT

//! A pluggable Winternitz one-time signature *scheme* for security analysis,
//! defensive message hardening, parameter cross-checking, and self-contained
//! educational demonstrations.
//!
//! Real W-OTS implementations vary along a handful of axes: the alphabet/base `w`,
//! the chain top (public-key position), the *direction* in which words map to hash
//! counts, the digest/chain hash, the chain element length, and the (possibly buggy
//! or absent) checksum. A [`Scheme`] captures all of these so the same analysis and
//! [`harden`] mitigation work against any W-OTS parameterization.
//!
//! The chain *direction* is the subtle one. A word `k` is signed by hashing its
//! chain element [`count`](Scheme::count) times; a forger reusing a signature can
//! only hash *forward*, so a target word `t` is forgeable from a signed word `s`
//! iff `count(t) >= count(s)`. Reverse-chain schemes sign `k` with `top - k` hashes
//! ([`Direction::Reverse`]), so forgeable targets have *smaller* words; classic
//! W-OTS / RFC 8391 signs `k` with `k` hashes ([`Direction::Forward`]), so they
//! have *larger* words. Either way the security analysis is identical; what breaks
//! the scheme is dropping or misimplementing the checksum, not the direction.
//!
//! ```
//! use winternitz_shield::scheme::{self, Wots};
//!
//! // A checksum-less scheme is forgeable after one signature: an all-`0xff`
//! // reverse-chain digest has zero forgery work.
//! let vuln = Wots::checksumless();
//! assert_eq!(scheme::message_work_from_words(&vuln, &[0xff; 32]), 0.0);
//!
//! // The correct reference scheme blocks every forgery, however cheap the message.
//! let classic = Wots::classic();
//! let demo = scheme::run_ephemeral_demo(&classic, 100, 100_000);
//! assert!(demo.forged_message.is_none());
//! ```

use std::time::{Duration, Instant};

use rand::prelude::*;
use rayon::prelude::*;
use sha3::{Digest, Keccak256};

use crate::checksum::{ChecksumModel, CorrectChecksum, MissingChecksum};
use crate::generator::{MessageGenerator, Random, counter_message};

/// Compute Keccak-256 of `data`.
#[inline]
fn keccak(data: &[u8]) -> [u8; DIGITS] {
    Keccak256::digest(data).into()
}

/// Number of base-256 digits in a 256-bit message hash (one per `keccak256` byte).
pub const DIGITS: usize = 32;

/// Default chain hash length in bytes (full 256-bit hash output).
pub const DEFAULT_HASH_LEN: usize = 32;

// --------------------------------------------------------------------------- //
// Scheme components
// --------------------------------------------------------------------------- //

/// The hash used both to digest a message into words and as the chain step.
///
/// Currently Keccak-256 is compiled in. Adding SHA-256 or BLAKE3 is a new
/// dependency plus another match arm here.
#[derive(Clone, Copy)]
pub enum HashFn {
    /// Keccak-256.
    Keccak256,
}

impl HashFn {
    /// Digest a message to bytes (later split into base-`w` words).
    fn digest(self, message: &[u8]) -> Vec<u8> {
        match self {
            HashFn::Keccak256 => keccak(message).to_vec(),
        }
    }

    /// One hash-chain step, truncated to `len` bytes.
    fn step(self, x: &[u8], len: usize) -> Vec<u8> {
        match self {
            HashFn::Keccak256 => keccak(x)[..len].to_vec(),
        }
    }
}

/// How a word value maps to the number of hashes used to sign it.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    /// Classic W-OTS / RFC 8391: a word `k` is signed with `k` hashes (public key
    /// at `top`); forgeable targets have *larger* words.
    Forward,
    /// Reverse chains: a word `k` is signed with `top - k` hashes; forgeable
    /// targets have *smaller* words.
    Reverse,
}

// --------------------------------------------------------------------------- //
// The Scheme trait
// --------------------------------------------------------------------------- //

/// A concrete Winternitz scheme. The analysis (work, forgeability, mitigation)
/// and reference signing/verification are all written against this trait.
pub trait Scheme: Sync {
    /// Human-readable name, for output.
    fn name(&self) -> &str;
    /// Alphabet size: every message/checksum word is in `0..w()`.
    fn w(&self) -> usize;
    /// Chain top: the public key element is the secret hashed `top()` times, and a
    /// word is signed with `count(word) <= top()` hashes.
    fn top(&self) -> usize;
    /// Length in bytes of each hash-chain node (the hash output is truncated to this).
    fn hash_len(&self) -> usize;
    /// Hashes used to sign a chain whose word value is `word` — the chain direction.
    /// Invariant: `count(word) <= top()` for every `word` in `0..w()`.
    fn count(&self, word: u8) -> usize;
    /// The base-`w` message words actually signed: digest, then split into base-`w`.
    fn message_words(&self, message: &[u8]) -> Vec<u8>;
    /// The (possibly buggy or absent) checksum appended after the message words.
    fn checksum(&self) -> &dyn ChecksumModel;
    /// One hash-chain step (already truncated to [`hash_len`](Scheme::hash_len)).
    fn chain_step(&self, x: &[u8]) -> Vec<u8>;
}

// --------------------------------------------------------------------------- //
// Wots: a parameterized Scheme + presets
// --------------------------------------------------------------------------- //

/// A fully parameterized Winternitz scheme. Build one from a preset
/// ([`Wots::checksumless`] or [`Wots::classic`]) and override individual fields
/// to match any target W-OTS implementation.
pub struct Wots {
    /// Human-readable name.
    pub name: &'static str,
    /// Alphabet size (a power of two in `2..=256`).
    pub w: usize,
    /// Chain top / public-key position (`>= w - 1`).
    pub top: usize,
    /// Chain direction.
    pub direction: Direction,
    /// Digest and chain hash.
    pub hash: HashFn,
    /// Chain hash length in bytes (`1..=32`).
    pub hash_len: usize,
    /// Checksum model (only the base-256 models are supported; see [`Wots::validate`]).
    pub checksum: Box<dyn ChecksumModel>,
}

impl Wots {
    /// A checksum-less base-256 W-OTS preset with reverse chains and **no checksum**.
    ///
    /// Matches the chain convention of naive checksum-less implementations (e.g.
    /// `solana-winternitz` v0.1.1 with `hash_len = 28`).
    pub fn checksumless() -> Self {
        Self {
            name: "checksumless",
            w: 256,
            top: 256,
            direction: Direction::Reverse,
            hash: HashFn::Keccak256,
            hash_len: DEFAULT_HASH_LEN,
            checksum: Box::new(MissingChecksum),
        }
    }

    /// The correct reference scheme (classic W-OTS / RFC 8391 convention): base-256,
    /// forward chains, and a correct checksum — provably unforgeable.
    pub fn classic() -> Self {
        Self {
            name: "classic",
            w: 256,
            top: 255,
            direction: Direction::Forward,
            hash: HashFn::Keccak256,
            hash_len: DEFAULT_HASH_LEN,
            checksum: Box::new(CorrectChecksum),
        }
    }

    /// Check that the parameters are internally consistent and supported. Returns a
    /// human-readable error otherwise.
    pub fn validate(&self) -> Result<(), String> {
        if self.w < 2 || self.w > 256 || !self.w.is_power_of_two() {
            return Err(format!(
                "w must be a power of two in 2..=256, got {}",
                self.w
            ));
        }
        if self.top < self.w - 1 {
            return Err(format!(
                "top ({}) must be >= w - 1 ({})",
                self.top,
                self.w - 1
            ));
        }
        if self.hash_len == 0 || self.hash_len > DIGITS {
            return Err(format!(
                "hash_len must be in 1..={DIGITS}, got {}",
                self.hash_len
            ));
        }
        // The checksum models compute a base-256 checksum, so they only make sense
        // when the message decomposes into 32 base-256 words.
        let has_checksum = !self.checksum.checksum_bytes(&[0u8; DIGITS]).is_empty();
        if has_checksum && self.message_words(&[]).len() != DIGITS {
            return Err(format!(
                "checksum '{}' is only defined for the base-256 (w = 256) scheme",
                self.checksum.name()
            ));
        }
        Ok(())
    }
}

impl Scheme for Wots {
    fn name(&self) -> &str {
        self.name
    }
    fn w(&self) -> usize {
        self.w
    }
    fn top(&self) -> usize {
        self.top
    }
    fn hash_len(&self) -> usize {
        self.hash_len
    }
    fn count(&self, word: u8) -> usize {
        match self.direction {
            Direction::Forward => word as usize,
            Direction::Reverse => self.top - word as usize,
        }
    }
    fn message_words(&self, message: &[u8]) -> Vec<u8> {
        base_w_words(&self.hash.digest(message), self.w)
    }
    fn checksum(&self) -> &dyn ChecksumModel {
        self.checksum.as_ref()
    }
    fn chain_step(&self, x: &[u8]) -> Vec<u8> {
        self.hash.step(x, self.hash_len)
    }
}

/// The base-256 digits of a Keccak-256 message digest.
#[inline]
pub fn digits(message: &[u8]) -> [u8; DIGITS] {
    keccak(message)
}

/// Split a digest into base-`w` words, MSB-first. Requires `w` to be a power of two
/// in `2..=256`; for `w == 256` this is the identity over the bytes.
fn base_w_words(bytes: &[u8], w: usize) -> Vec<u8> {
    let bits = w.trailing_zeros() as usize;
    if bits >= 8 {
        return bytes.to_vec();
    }
    let per_byte = 8 / bits;
    let mask = (w - 1) as u8;
    let mut out = Vec::with_capacity(bytes.len() * per_byte);
    for &b in bytes {
        for i in (0..per_byte).rev() {
            out.push((b >> (i * bits)) & mask);
        }
    }
    out
}

/// The checksum words for `message_words`, or empty for schemes without a checksum.
/// The checksum models are base-256 only, so this returns empty unless there are
/// exactly [`DIGITS`] words (enforced by [`Wots::validate`]).
fn checksum_words(scheme: &dyn Scheme, message_words: &[u8]) -> Vec<u8> {
    if message_words.len() == DIGITS {
        let arr: [u8; DIGITS] = message_words.try_into().expect("checked length");
        scheme.checksum().checksum_bytes(&arr)
    } else {
        Vec::new()
    }
}

// --------------------------------------------------------------------------- //
// Chain counts, forgeability, and work
// --------------------------------------------------------------------------- //

/// Number of chains a signature has under `scheme`: one per message word plus one
/// per checksum word.
pub fn num_chains(scheme: &dyn Scheme) -> usize {
    let words = scheme.message_words(&[]);
    words.len() + checksum_words(scheme, &words).len()
}

/// The per-chain hash counts the scheme signs for `message`: message words then
/// checksum words, each mapped through [`Scheme::count`].
pub fn chain_counts(scheme: &dyn Scheme, message: &[u8]) -> Vec<usize> {
    chain_counts_from_words(scheme, &scheme.message_words(message))
}

/// Like [`chain_counts`], but from already-derived base-`w` message words — for a
/// digest supplied directly, with no preimage to hash.
pub fn chain_counts_from_words(scheme: &dyn Scheme, message_words: &[u8]) -> Vec<usize> {
    let cs = checksum_words(scheme, message_words);
    message_words
        .iter()
        .chain(cs.iter())
        .map(|&x| scheme.count(x))
        .collect()
}

/// The base-`w` words a digest decomposes into under `scheme` (no hashing).
pub fn words_from_digest(scheme: &dyn Scheme, digest: &[u8]) -> Vec<u8> {
    base_w_words(digest, scheme.w())
}

/// A target is forgeable from a signed message iff every chain can advance forward
/// (every target count `>=` the signed count) and the two count vectors differ.
#[inline]
pub fn is_forgeable(signed: &[usize], target: &[usize]) -> bool {
    signed != target && signed.iter().zip(target).all(|(s, t)| s <= t)
}

/// Forgery work contributed by one signed word: `log2(w / #forgeable targets)`,
/// where a target word `t` is forgeable iff `count(t) >= count(signed)`. Derived
/// from [`Scheme::count`], so it is correct for any direction with no per-direction
/// formula.
fn per_word_work(scheme: &dyn Scheme, signed: u8) -> f64 {
    let c = scheme.count(signed);
    let forgeable = (0..scheme.w() as u16)
        .filter(|&t| scheme.count(t as u8) >= c)
        .count();
    (scheme.w() as f64 / forgeable as f64).log2()
}

/// The message-word barrier `W`, summed over the signed message words.
fn message_word_work(scheme: &dyn Scheme, message_words: &[u8]) -> f64 {
    message_words
        .iter()
        .map(|&x| per_word_work(scheme, x))
        .sum()
}

/// Precompute the per-word forgery work table (`table[word] = log2(w / #forgeable targets)`).
///
/// Using this table in hot loops avoids recomputing the `O(w)` scan per word.
pub fn per_word_work_table(scheme: &dyn Scheme) -> Vec<f64> {
    (0..scheme.w() as u16)
        .map(|v| per_word_work(scheme, v as u8))
        .collect()
}

/// The checksum's *marginal* contribution to security: among targets already
/// forgeable in the message words, the fraction whose checksum chains are also
/// forgeable. Returns `1.0` for a scheme with no checksum. The extra security the
/// checksum buys is `-log2(rate)` bits.
///
/// # Panics
/// Panics if the scheme has a checksum and `samples` is 0.
pub fn conditional_pass_rate(scheme: &dyn Scheme, signed_words: &[u8], samples: u64) -> f64 {
    let signed_cs = checksum_words(scheme, signed_words);
    if signed_cs.is_empty() {
        return 1.0;
    }
    assert!(samples > 0, "need at least one sample");
    // Forgeable message-word choices per position: { v : count(v) >= count(signed) }.
    let choices: Vec<Vec<u8>> = signed_words
        .iter()
        .map(|&sw| {
            let c = scheme.count(sw);
            (0..scheme.w() as u16)
                .map(|v| v as u8)
                .filter(|&v| scheme.count(v) >= c)
                .collect()
        })
        .collect();
    let signed_cs_counts: Vec<usize> = signed_cs.iter().map(|&b| scheme.count(b)).collect();

    let passed: u64 = (0..samples)
        .into_par_iter()
        .map_init(
            || (rand::rng(), vec![0u8; signed_words.len()]),
            |(rng, target), _| {
                for (t, ch) in target.iter_mut().zip(&choices) {
                    *t = ch[rng.random_range(0..ch.len())];
                }
                if target.as_slice() == signed_words {
                    return 0u64; // same message, not a forgery
                }
                // Checksum chains forgeable iff none must move backward.
                let ok = checksum_words(scheme, target)
                    .iter()
                    .zip(&signed_cs_counts)
                    .all(|(&tb, &sc)| scheme.count(tb) >= sc);
                u64::from(ok)
            },
        )
        .sum();
    passed as f64 / samples as f64
}

/// Total forgery work `W = log2(D)` for `message` under `scheme`, in bits: the exact
/// message-word barrier plus the (sampled) checksum marginal. Returns
/// [`f64::INFINITY`] when the checksum blocks every sampled target.
pub fn work(scheme: &dyn Scheme, message: &[u8], samples: u64) -> f64 {
    work_from_words(scheme, &scheme.message_words(message), samples)
}

/// Like [`work`], but from already-derived base-`w` message words.
pub fn work_from_words(scheme: &dyn Scheme, message_words: &[u8], samples: u64) -> f64 {
    let msg_bits = message_word_work(scheme, message_words);
    if checksum_words(scheme, message_words).is_empty() {
        return msg_bits;
    }
    match conditional_pass_rate(scheme, message_words, samples) {
        0.0 => f64::INFINITY,
        rate => msg_bits - rate.log2(),
    }
}

/// The message-word forgery barrier for `message`, excluding any checksum. Equals
/// the full [`work`] for checksum-less schemes.
pub fn message_work(scheme: &dyn Scheme, message: &[u8]) -> f64 {
    message_word_work(scheme, &scheme.message_words(message))
}

/// Like [`message_work`], but from already-derived base-`w` message words.
pub fn message_work_from_words(scheme: &dyn Scheme, message_words: &[u8]) -> f64 {
    message_word_work(scheme, message_words)
}

// --------------------------------------------------------------------------- //
// Reference W-OTS signing & parameter cross-checking
// --------------------------------------------------------------------------- //

fn hash_n(scheme: &dyn Scheme, mut x: Vec<u8>, n: usize) -> Vec<u8> {
    for _ in 0..n {
        x = scheme.chain_step(&x);
    }
    x
}

/// A reference Winternitz keypair with one chain per message/checksum word, using
/// the scheme's hash, hash length, and chain top.
///
/// Use [`SimKeypair::from_seeds`] or [`SimKeypair::from_master_seed`] with a
/// **disposable test key** to cross-check that your chosen [`Scheme`] parameters
/// produce the exact same public key and signature as the W-OTS implementation you
/// are defending before running [`harden`].
pub struct SimKeypair {
    secret: Vec<Vec<u8>>,
}

impl SimKeypair {
    /// Generate a fresh ephemeral keypair with `chains` independent secret chain seeds.
    pub fn generate(scheme: &dyn Scheme, chains: usize) -> Self {
        let mut rng = rand::rng();
        let secret = (0..chains)
            .map(|_| {
                let mut s = vec![0u8; scheme.hash_len()];
                rng.fill(&mut s[..]);
                s
            })
            .collect();
        Self { secret }
    }

    /// Construct a keypair from explicit per-chain secret seeds (for deterministic
    /// test-vector comparison against another W-OTS implementation).
    pub fn from_seeds(secret: Vec<Vec<u8>>) -> Self {
        Self { secret }
    }

    /// Deterministically derive `num_chains(scheme)` chain seeds from a single
    /// disposable `master_seed` (`keccak256(master_seed || index_u32_be)[..hash_len]`).
    pub fn from_master_seed(scheme: &dyn Scheme, master_seed: &[u8]) -> Self {
        let chains = num_chains(scheme);
        let len = scheme.hash_len();
        let mut buf = Vec::with_capacity(master_seed.len() + 4);
        buf.extend_from_slice(master_seed);
        let secret = (0..chains)
            .map(|i| {
                buf.truncate(master_seed.len());
                buf.extend_from_slice(&(i as u32).to_be_bytes());
                keccak(&buf)[..len].to_vec()
            })
            .collect();
        Self { secret }
    }

    /// The secret chain seeds.
    pub fn secret(&self) -> &[Vec<u8>] {
        &self.secret
    }

    /// The public key: each secret seed hashed to the top of its chain.
    pub fn pubkey(&self, scheme: &dyn Scheme) -> Vec<Vec<u8>> {
        self.secret
            .iter()
            .map(|s| hash_n(scheme, s.clone(), scheme.top()))
            .collect()
    }

    /// Sign per-chain counts: chain `i` is its seed hashed `counts[i]` times.
    pub fn sign(&self, scheme: &dyn Scheme, counts: &[usize]) -> Vec<Vec<u8>> {
        self.secret
            .iter()
            .zip(counts)
            .map(|(s, &c)| hash_n(scheme, s.clone(), c))
            .collect()
    }
}

/// Recover the public key from a signature by hashing each element to the top of
/// its chain. A signature verifies iff this equals the signer's public key.
pub fn recover(scheme: &dyn Scheme, sig: &[Vec<u8>], counts: &[usize]) -> Vec<Vec<u8>> {
    sig.iter()
        .zip(counts)
        .map(|(e, &c)| hash_n(scheme, e.clone(), scheme.top() - c))
        .collect()
}

// --------------------------------------------------------------------------- //
// Defensive mitigation
// --------------------------------------------------------------------------- //

/// The hardest-to-forge message found while grinding (the mitigation result).
pub struct Hardened {
    /// The chosen message, ready to be signed.
    pub message: Vec<u8>,
    /// Its forgery work `W = log2(D)`, in bits. Higher is safer.
    pub work: f64,
    /// How many candidates were generated to find it.
    pub candidates: u64,
    /// Whether `work` reached the requested `target_work`.
    pub reached_target: bool,
}

/// Grind up to `max_candidates` messages from `generator` under `scheme`, keeping
/// the one with the highest forgery work; stop early once a candidate reaches
/// `target_work`. `samples` is the checksum Monte-Carlo budget (ignored for
/// checksum-less schemes, where the work is exact).
///
/// # Panics
/// Panics if `max_candidates` is 0.
pub fn harden<G: MessageGenerator>(
    scheme: &dyn Scheme,
    generator: &mut G,
    target_work: f64,
    max_candidates: u64,
    samples: u64,
) -> Hardened {
    assert!(max_candidates > 0, "need at least one candidate");
    // Precompute the per-word work once (O(w^2)); the hot loop is then O(words).
    let table = per_word_work_table(scheme);
    let has_checksum = num_chains(scheme) > scheme.message_words(&[]).len();

    let mut best: Option<Hardened> = None;
    let mut produced = 0u64;
    for _ in 0..max_candidates {
        let msg = generator.next();
        produced += 1;
        let words = scheme.message_words(msg.as_ref());
        let msg_bits: f64 = words.iter().map(|&x| table[x as usize]).sum();
        let w = if has_checksum {
            match conditional_pass_rate(scheme, &words, samples) {
                0.0 => f64::INFINITY,
                rate => msg_bits - rate.log2(),
            }
        } else {
            msg_bits
        };
        if best.as_ref().is_none_or(|b| w > b.work) {
            best = Some(Hardened {
                message: msg.as_ref().to_vec(),
                work: w,
                candidates: produced,
                reached_target: false,
            });
        }
        if w >= target_work {
            break;
        }
    }

    let mut best = best.expect("at least one candidate was generated");
    best.candidates = produced;
    best.reached_target = best.work >= target_work;
    best
}

/// Whether `scheme` is a plain base-256 Keccak-256 checksum-less scheme that can
/// use the allocation-free parallel fast path.
fn is_plain_keccak_base256(scheme: &dyn Scheme) -> bool {
    scheme.w() == 256
        && num_chains(scheme) == DIGITS
        && scheme.message_words(&[]).as_slice() == digits(&[])
}

/// Parallel, allocation-free mitigation for template messages
/// (`prefix || counter (u64) || suffix`) starting at `start`.
///
/// Uses all CPU cores when `scheme` is a plain base-256 Keccak-256 checksum-less
/// scheme; otherwise falls back to [`harden`].
///
/// # Panics
/// Panics if `max_candidates` is 0.
#[allow(clippy::too_many_arguments)]
pub fn harden_template(
    scheme: &dyn Scheme,
    prefix: &[u8],
    suffix: &[u8],
    start: u64,
    endian: crate::generator::Endian,
    target_work: f64,
    max_candidates: u64,
    samples: u64,
) -> Hardened {
    assert!(max_candidates > 0, "need at least one candidate");
    if !is_plain_keccak_base256(scheme) {
        let mut generator =
            crate::generator::Template::new(prefix.to_vec(), suffix.to_vec(), start, endian);
        return harden(scheme, &mut generator, target_work, max_candidates, samples);
    }

    let table: [f64; 256] = per_word_work_table(scheme).try_into().expect("w == 256");
    const CHUNK: u64 = 4096;
    const MAX_BATCH: u64 = 1_048_576;

    let mut evaluated = 0u64;
    let mut batch_cap = 16_384u64;
    let mut best_work = f64::NEG_INFINITY;
    let mut best_counter = start;

    while evaluated < max_candidates {
        let batch_len = (max_candidates - evaluated).min(batch_cap);
        batch_cap = (batch_cap * 2).min(MAX_BATCH);
        let batch_start = evaluated;
        let chunks = batch_len.div_ceil(CHUNK);

        let batch_best = (0..chunks)
            .into_par_iter()
            .map_init(
                || {
                    let mut buf = Vec::with_capacity(prefix.len() + 8 + suffix.len());
                    buf.extend_from_slice(prefix);
                    buf.extend_from_slice(&[0u8; 8]);
                    buf.extend_from_slice(suffix);
                    buf
                },
                |buf, chunk| {
                    let c_start = chunk * CHUNK;
                    let c_end = (c_start + CHUNK).min(batch_len);
                    let mut local_best = f64::NEG_INFINITY;
                    let mut local_counter = start;
                    for offset in c_start..c_end {
                        let counter = start.wrapping_add(batch_start + offset);
                        buf[prefix.len()..prefix.len() + 8]
                            .copy_from_slice(&endian.to_bytes(counter));
                        let d = digits(buf);
                        let w: f64 = d.iter().map(|&b| table[b as usize]).sum();
                        if w > local_best {
                            local_best = w;
                            local_counter = counter;
                            if w >= target_work {
                                return (local_best, local_counter, true);
                            }
                        }
                    }
                    (local_best, local_counter, false)
                },
            )
            .reduce(
                || (f64::NEG_INFINITY, start, false),
                |a, b| match (a.2, b.2) {
                    (true, false) => a,
                    (false, true) => b,
                    _ => {
                        if b.0 > a.0 {
                            b
                        } else {
                            a
                        }
                    }
                },
            );

        evaluated += batch_len;
        if batch_best.0 > best_work {
            best_work = batch_best.0;
            best_counter = batch_best.1;
        }
        if batch_best.2 {
            break;
        }
    }

    let mut message = Vec::with_capacity(prefix.len() + 8 + suffix.len());
    message.extend_from_slice(prefix);
    message.extend_from_slice(&endian.to_bytes(best_counter));
    message.extend_from_slice(suffix);

    Hardened {
        message,
        work: best_work,
        candidates: evaluated,
        reached_target: best_work >= target_work,
    }
}

/// Parallel, allocation-free mitigation over random 32-byte messages.
///
/// Uses all CPU cores when `scheme` is a plain base-256 Keccak-256 checksum-less
/// scheme; otherwise falls back to [`harden`].
///
/// # Panics
/// Panics if `max_candidates` is 0.
pub fn harden_random(
    scheme: &dyn Scheme,
    target_work: f64,
    max_candidates: u64,
    samples: u64,
) -> Hardened {
    assert!(max_candidates > 0, "need at least one candidate");
    if !is_plain_keccak_base256(scheme) {
        let mut generator = Random::default();
        return harden(scheme, &mut generator, target_work, max_candidates, samples);
    }

    let table: [f64; 256] = per_word_work_table(scheme).try_into().expect("w == 256");
    const CHUNK: u64 = 4096;
    const MAX_BATCH: u64 = 1_048_576;

    let mut evaluated = 0u64;
    let mut batch_cap = 16_384u64;
    let mut best_work = f64::NEG_INFINITY;
    let mut best_msg = [0u8; 32];

    while evaluated < max_candidates {
        let batch_len = (max_candidates - evaluated).min(batch_cap);
        batch_cap = (batch_cap * 2).min(MAX_BATCH);
        let chunks = batch_len.div_ceil(CHUNK);

        let batch_best = (0..chunks)
            .into_par_iter()
            .map_init(rand::rng, |rng, chunk| {
                let c_start = chunk * CHUNK;
                let c_end = (c_start + CHUNK).min(batch_len);
                let mut local_best = f64::NEG_INFINITY;
                let mut local_msg = [0u8; 32];
                let mut cand = [0u8; 32];
                for _ in c_start..c_end {
                    rng.fill(&mut cand);
                    let d = digits(&cand);
                    let w: f64 = d.iter().map(|&b| table[b as usize]).sum();
                    if w > local_best {
                        local_best = w;
                        local_msg = cand;
                        if w >= target_work {
                            return (local_best, local_msg, true);
                        }
                    }
                }
                (local_best, local_msg, false)
            })
            .reduce(
                || (f64::NEG_INFINITY, [0u8; 32], false),
                |a, b| match (a.2, b.2) {
                    (true, false) => a,
                    (false, true) => b,
                    _ => {
                        if b.0 > a.0 {
                            b
                        } else {
                            a
                        }
                    }
                },
            );

        evaluated += batch_len;
        if batch_best.0 > best_work {
            best_work = batch_best.0;
            best_msg = batch_best.1;
        }
        if batch_best.2 {
            break;
        }
    }

    Hardened {
        message: best_msg.to_vec(),
        work: best_work,
        candidates: evaluated,
        reached_target: best_work >= target_work,
    }
}

// --------------------------------------------------------------------------- //
// Self-contained educational PoC demo (ephemeral keys only; no external targets)
// --------------------------------------------------------------------------- //

/// Outcome of a self-contained ephemeral-key proof-of-concept run.
pub struct DemoResult {
    /// The locally generated message that was signed by the ephemeral keypair.
    pub signed_message: Vec<u8>,
    /// Message-word forgery work `W` of `signed_message`, in bits.
    pub message_work: f64,
    /// A distinct toy message whose forged signature verified under the ephemeral
    /// public key, or `None` if no forgeable target was found within the budget.
    pub forged_message: Option<Vec<u8>>,
    /// Wall-clock duration of the search + forgery step.
    pub elapsed: Duration,
}

/// Run a self-contained educational proof-of-concept against `scheme` using a
/// **freshly generated ephemeral keypair** and synthetic random messages.
///
/// Selects the lowest-work candidate out of `chosen_messages` random draws (modeling
/// a chosen-message scenario), signs it with the ephemeral key, searches up to
/// `max_hashes` toy counter messages for a forgeable target, and verifies any found
/// forgery against the ephemeral public key. Never accepts external signatures,
/// public keys, or target digests.
///
/// # Panics
/// Panics if `chosen_messages` is 0.
pub fn run_ephemeral_demo(
    scheme: &dyn Scheme,
    chosen_messages: u64,
    max_hashes: u64,
) -> DemoResult {
    let kp = SimKeypair::generate(scheme, num_chains(scheme));
    let pk = kp.pubkey(scheme);

    let (signed_message, msg_work) = find_easiest(scheme, &mut Random::default(), chosen_messages);
    let signed_counts = chain_counts(scheme, &signed_message);
    let sig = kp.sign(scheme, &signed_counts);
    assert_eq!(
        recover(scheme, &sig, &signed_counts),
        pk,
        "freshly signed ephemeral message must verify"
    );

    let start = Instant::now();
    let forged_message = find_forgeable_from_counts(scheme, &signed_counts, max_hashes).map(|t| {
        let target_counts = chain_counts(scheme, &t);
        let forged = forge_internal(scheme, &sig, &signed_counts, &target_counts);
        assert_eq!(
            recover(scheme, &forged, &target_counts),
            pk,
            "forged signature must verify under the ephemeral pubkey"
        );
        t.to_vec()
    });

    DemoResult {
        signed_message,
        message_work: msg_work,
        forged_message,
        elapsed: start.elapsed(),
    }
}

/// Internal helper: advance every chain forward from `signed` to `target`.
fn forge_internal(
    scheme: &dyn Scheme,
    sig: &[Vec<u8>],
    signed: &[usize],
    target: &[usize],
) -> Vec<Vec<u8>> {
    sig.iter()
        .zip(signed)
        .zip(target)
        .map(|((e, &s), &t)| hash_n(scheme, e.clone(), t - s))
        .collect()
}

/// Internal helper: parallel search over toy [`counter_message`] candidates.
fn find_forgeable_from_counts(
    scheme: &dyn Scheme,
    signed_counts: &[usize],
    budget: u64,
) -> Option<[u8; 32]> {
    const CHUNK: u64 = 4096;
    let chunks = budget.div_ceil(CHUNK);

    // Allocation-free fast path for the common base-256 Keccak-256 checksum-less
    // case so the educational demo completes in milliseconds on a laptop.
    let is_plain_base256 = signed_counts.len() == DIGITS && is_plain_keccak_base256(scheme);
    if is_plain_base256 {
        let is_reverse = scheme.count(0) > scheme.count(255);
        let signed_digits: [u8; DIGITS] = signed_counts
            .iter()
            .map(|&c| {
                if is_reverse {
                    (scheme.top() - c) as u8
                } else {
                    c as u8
                }
            })
            .collect::<Vec<_>>()
            .try_into()
            .expect("checked length");

        return (0..chunks).into_par_iter().find_map_any(|chunk| {
            let start = chunk * CHUNK;
            let end = (start + CHUNK).min(budget);
            (start..end).find_map(|i| {
                let msg = counter_message(i);
                let d = digits(&msg);
                let ok = if is_reverse {
                    d != signed_digits && d.iter().zip(&signed_digits).all(|(t, s)| t <= s)
                } else {
                    d != signed_digits && d.iter().zip(&signed_digits).all(|(t, s)| t >= s)
                };
                ok.then_some(msg)
            })
        });
    }

    (0..chunks).into_par_iter().find_map_any(|chunk| {
        let start = chunk * CHUNK;
        let end = (start + CHUNK).min(budget);
        (start..end).find_map(|i| {
            let msg = counter_message(i);
            is_forgeable(signed_counts, &chain_counts(scheme, &msg)).then_some(msg)
        })
    })
}

/// Internal helper: keep the lowest-work candidate out of `candidates` draws.
fn find_easiest<G: MessageGenerator>(
    scheme: &dyn Scheme,
    generator: &mut G,
    candidates: u64,
) -> (Vec<u8>, f64) {
    assert!(candidates > 0, "need at least one candidate");
    let table: Vec<f64> = (0..scheme.w() as u16)
        .map(|v| per_word_work(scheme, v as u8))
        .collect();
    let mut best: Option<(Vec<u8>, f64)> = None;
    for _ in 0..candidates {
        let msg = generator.next();
        let words = scheme.message_words(msg.as_ref());
        let work: f64 = words.iter().map(|&x| table[x as usize]).sum();
        if best.as_ref().is_none_or(|(_, w)| work < *w) {
            best = Some((msg.as_ref().to_vec(), work));
        }
    }
    best.expect("at least one candidate was generated")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checksumless_work_matches_closed_form() {
        let s = Wots::checksumless();
        let mut rng = rand::rng();
        for _ in 0..200 {
            let mut msg = [0u8; 32];
            rng.fill(&mut msg);
            let generic = message_word_work(&s, &s.message_words(&msg));
            let closed_form: f64 = digits(&msg)
                .iter()
                .map(|&si| (256.0 / (si as f64 + 1.0)).log2())
                .sum();
            assert!(
                (generic - closed_form).abs() < 1e-9,
                "{generic} vs {closed_form}"
            );
        }
    }

    #[test]
    fn checksumless_forgeability_is_digitwise_le() {
        let s = Wots::checksumless();
        for (a, b) in [
            (&b"alice"[..], &b"bob"[..]),
            (&b"one"[..], &b"two"[..]),
            (&b"x"[..], &b"x"[..]),
        ] {
            let (da, db) = (digits(a), digits(b));
            let digitwise = da != db && db.iter().zip(&da).all(|(t, s)| t <= s);
            assert_eq!(
                is_forgeable(&chain_counts(&s, a), &chain_counts(&s, b)),
                digitwise
            );
        }
    }

    #[test]
    fn presets_validate() {
        assert!(Wots::checksumless().validate().is_ok());
        assert!(Wots::classic().validate().is_ok());
    }

    #[test]
    fn base_w_decomposition() {
        assert_eq!(base_w_words(&[0xAB], 256), vec![0xAB]);
        assert_eq!(base_w_words(&[0xAB], 16), vec![0xA, 0xB]);
        assert_eq!(
            base_w_words(&[0b1110_0100], 4),
            vec![0b11, 0b10, 0b01, 0b00]
        );
    }

    #[test]
    fn classic_checksum_blocks_forgery() {
        let s = Wots::classic();
        assert_eq!(conditional_pass_rate(&s, &[200u8; DIGITS], 100_000), 0.0);
        let demo = run_ephemeral_demo(&s, 100, 200_000);
        assert!(demo.forged_message.is_none());
    }

    #[test]
    fn missing_checksum_adds_no_security() {
        let s = Wots::checksumless();
        assert_eq!(conditional_pass_rate(&s, &[123u8; DIGITS], 1_000), 1.0);
        assert_eq!(num_chains(&s), DIGITS);
    }

    #[test]
    fn buggy_checksums_are_weaker_than_correct() {
        use crate::checksum::{SumChecksum, TruncatedChecksum};
        let words = [200u8; DIGITS];
        let mut sum = Wots::checksumless();
        sum.checksum = Box::new(SumChecksum);
        let mut trunc = Wots::checksumless();
        trunc.checksum = Box::new(TruncatedChecksum);
        assert!(conditional_pass_rate(&sum, &words, 200_000) > 0.0);
        assert!(conditional_pass_rate(&trunc, &words, 200_000) > 0.0);
    }

    #[test]
    fn lowering_w_requires_no_checksum() {
        let mut s = Wots::classic();
        s.w = 16;
        s.top = 15;
        assert!(s.validate().is_err());
        s.checksum = Box::new(MissingChecksum);
        assert!(s.validate().is_ok());
    }

    #[test]
    fn ephemeral_demo_forges_checksumless_and_verifies() {
        let s = Wots::checksumless();
        let demo = run_ephemeral_demo(&s, 200_000, 30_000_000);
        let forged = demo
            .forged_message
            .expect("low-work checksum-less message should be forgeable");
        assert_ne!(forged, demo.signed_message);
    }

    #[test]
    fn deterministic_test_vector_roundtrips() {
        let mut s = Wots::checksumless();
        s.hash_len = 28;
        let kp1 = SimKeypair::from_master_seed(&s, b"test-seed");
        let kp2 = SimKeypair::from_master_seed(&s, b"test-seed");
        assert_eq!(kp1.secret(), kp2.secret());
        let counts = chain_counts(&s, b"hello");
        let sig = kp1.sign(&s, &counts);
        assert_eq!(recover(&s, &sig, &counts), kp1.pubkey(&s));
    }

    #[test]
    fn digits_are_keccak256() {
        assert_eq!(
            digits(b"test"),
            <[u8; 32]>::from(Keccak256::digest(b"test"))
        );
    }
}
