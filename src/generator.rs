// Copyright (c) Quentin Kniep
// SPDX-License-Identifier: MIT

//! Valid-message generators — the seam between this library and a concrete use
//! case.
//!
//! Both the [mitigation](crate::scheme::harden) and the [analysis](crate::analysis)
//! are written against a *generator*: something that yields a stream of messages
//! that are all valid in your context (e.g. spendable transactions for a vault).
//! The library hashes each one and reasons about its forgeability; it never needs
//! to know what makes a message "valid".
//!
//! The simplest generator is a closure, thanks to the blanket impl below:
//!
//! ```
//! use winternitz_shield::generator::MessageGenerator;
//!
//! let mut counter = 0u64;
//! let mut make_message = move || counter.to_le_bytes(); // FnMut() -> [u8; 8]
//! let _first = make_message.next();
//! ```

use rand::prelude::*;

/// A source of valid messages to feed the mitigation or analysis.
///
/// Implemented for any `FnMut() -> M` where `M: AsRef<[u8]>`, so a plain closure
/// is a generator. `Message` is borrowed as bytes via [`AsRef`], so generators
/// that emit fixed-size messages (e.g. `[u8; 32]`) avoid per-candidate
/// allocation while variable-length ones can yield `Vec<u8>`.
pub trait MessageGenerator {
    /// The message type produced; only its bytes are used.
    type Message: AsRef<[u8]>;

    /// Produce the next candidate message.
    fn next(&mut self) -> Self::Message;
}

impl<F, M> MessageGenerator for F
where
    F: FnMut() -> M,
    M: AsRef<[u8]>,
{
    type Message = M;

    #[inline]
    fn next(&mut self) -> M {
        self()
    }
}

/// A deterministic generator indexed by a counter, used internally by the
/// parallel benchmark and ephemeral demo: candidate `i` is always the same
/// 32-byte message, so the search space can be split across threads without
/// shared state.
#[inline]
pub fn counter_message(i: u64) -> [u8; 32] {
    let mut msg = [0u8; 32];
    msg[..8].copy_from_slice(&i.to_be_bytes());
    msg
}

/// A [`MessageGenerator`] that walks [`counter_message`] from a starting index.
pub struct Counter {
    next: u64,
}

impl Counter {
    /// Start the counter at `start`.
    pub fn new(start: u64) -> Self {
        Self { next: start }
    }
}

impl Default for Counter {
    fn default() -> Self {
        Self::new(0)
    }
}

impl MessageGenerator for Counter {
    type Message = [u8; 32];

    #[inline]
    fn next(&mut self) -> [u8; 32] {
        let msg = counter_message(self.next);
        self.next += 1;
        msg
    }
}

/// A [`MessageGenerator`] that emits fresh random 32-byte messages. Models a
/// defender (or attacker) with no structure to exploit — every candidate is an
/// independent uniform draw.
pub struct Random<R = ThreadRng> {
    rng: R,
}

impl Default for Random<ThreadRng> {
    fn default() -> Self {
        Self { rng: rand::rng() }
    }
}

impl<R: Rng> Random<R> {
    /// Build a random generator over a caller-provided RNG (e.g. a seeded one).
    pub fn from_rng(rng: R) -> Self {
        Self { rng }
    }
}

impl<R: Rng> MessageGenerator for Random<R> {
    type Message = [u8; 32];

    #[inline]
    fn next(&mut self) -> [u8; 32] {
        let mut msg = [0u8; 32];
        self.rng.fill(&mut msg);
        msg
    }
}

/// Byte order for the incrementing `u64` field in [`Template`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Endian {
    /// Little-endian (`u64::to_le_bytes`).
    Little,
    /// Big-endian (`u64::to_be_bytes`).
    Big,
}

impl Endian {
    /// Encode `v` into 8 bytes using this byte order.
    #[inline]
    pub fn to_bytes(self, v: u64) -> [u8; 8] {
        match self {
            Endian::Little => v.to_le_bytes(),
            Endian::Big => v.to_be_bytes(),
        }
    }

    /// Decode 8 bytes into a `u64` using this byte order.
    #[inline]
    pub fn from_bytes(self, bytes: [u8; 8]) -> u64 {
        match self {
            Endian::Little => u64::from_le_bytes(bytes),
            Endian::Big => u64::from_be_bytes(bytes),
        }
    }
}

/// A [`MessageGenerator`] that emits `prefix || counter (u64) || suffix`,
/// incrementing `counter` by 1 on each draw.
///
/// Covers any binary message or transaction format that can be varied by bumping
/// an embedded 64-bit integer field (such as a priority fee, amount, or nonce).
pub struct Template {
    prefix: Vec<u8>,
    suffix: Vec<u8>,
    next: u64,
    endian: Endian,
}

impl Template {
    /// Construct a template generator emitting `prefix || counter || suffix`
    /// starting at `start`.
    pub fn new(prefix: Vec<u8>, suffix: Vec<u8>, start: u64, endian: Endian) -> Self {
        Self {
            prefix,
            suffix,
            next: start,
            endian,
        }
    }
}

impl MessageGenerator for Template {
    type Message = Vec<u8>;

    #[inline]
    fn next(&mut self) -> Vec<u8> {
        let mut msg = Vec::with_capacity(self.prefix.len() + 8 + self.suffix.len());
        msg.extend_from_slice(&self.prefix);
        msg.extend_from_slice(&self.endian.to_bytes(self.next));
        msg.extend_from_slice(&self.suffix);
        self.next = self.next.wrapping_add(1);
        msg
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn template_generator_encodes_prefix_counter_suffix() {
        let mut tmpl = Template::new(vec![0xaa, 0xbb], vec![0xcc], 42, Endian::Little);
        let first = tmpl.next();
        let second = tmpl.next();
        assert_eq!(&first[..2], &[0xaa, 0xbb]);
        assert_eq!(
            Endian::Little.from_bytes(first[2..10].try_into().unwrap()),
            42
        );
        assert_eq!(&first[10..], &[0xcc]);
        assert_eq!(
            Endian::Little.from_bytes(second[2..10].try_into().unwrap()),
            43
        );
    }
}
