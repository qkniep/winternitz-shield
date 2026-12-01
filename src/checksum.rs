// Copyright (c) Quentin Kniep
// SPDX-License-Identifier: MIT

//! Models of (possibly buggy) Winternitz checksums.
//!
//! Naive W-OTS implementations often omit the checksum entirely. Others include
//! a checksum that is *buggy* — wrong direction, truncated, or padded — losing
//! the monotonicity the checksum is supposed to enforce so that forgeries
//! reappear.
//!
//! Each implementation is modelled as a pluggable [`ChecksumModel`]. Plug one into a
//! [`Wots`](crate::scheme::Wots) (set its `checksum` field) and the generic engine in
//! [`crate::scheme`] analyzes and hardens messages against it — comparing the full
//! chain-count vector including the checksum chains. A correct checksum makes the
//! forgery predicate unsatisfiable; a buggy one does not.
//!
//! To study a new implementation, add a type implementing [`ChecksumModel`] and
//! reproduce just its checksum calculation in
//! [`checksum_bytes`](ChecksumModel::checksum_bytes).
//!
//! ```
//! use winternitz_shield::checksum::{CorrectChecksum, SumChecksum};
//! use winternitz_shield::scheme::{self, Wots};
//!
//! let words = [200u8; 32];
//! // Bolt a correct checksum onto the checksum-less scheme and it blocks every forgery;
//! // a reversed-direction checksum barely constrains the attacker.
//! let mut correct = Wots::checksumless();
//! correct.checksum = Box::new(CorrectChecksum);
//! assert_eq!(scheme::conditional_pass_rate(&correct, &words, 50_000), 0.0);
//!
//! let mut buggy = Wots::checksumless();
//! buggy.checksum = Box::new(SumChecksum);
//! assert!(scheme::conditional_pass_rate(&buggy, &words, 50_000) > 0.0);
//! ```

use crate::scheme::DIGITS;

/// A model of how a (possibly buggy) Winternitz implementation derives the checksum
/// words appended to the message words before signing.
///
/// To study a new implementation, add a type implementing this trait and reimplement
/// that implementation's checksum calculation in [`checksum_bytes`](Self::checksum_bytes).
/// Each returned byte becomes one additional hash chain, signed with the same chain
/// convention as the message words. Return an empty vector to model an implementation
/// with *no* checksum (the original vulnerability).
pub trait ChecksumModel: Sync {
    /// Human-readable name, for output.
    fn name(&self) -> &'static str;

    /// Compute the checksum bytes for the given message words.
    ///
    /// `msg_words[i]` is byte `i` of `keccak256(message)` (`0..=255`). Reproduce the
    /// modelled implementation's checksum here — including any wrong direction,
    /// truncation, padding, or endianness bug — and return it encoded as bytes.
    fn checksum_bytes(&self, msg_words: &[u8; DIGITS]) -> Vec<u8>;
}

/// No checksum at all — the classic naive W-OTS omission.
pub struct MissingChecksum;
impl ChecksumModel for MissingChecksum {
    fn name(&self) -> &'static str {
        "missing"
    }
    fn checksum_bytes(&self, _: &[u8; DIGITS]) -> Vec<u8> {
        Vec::new()
    }
}

/// Standard, correct W-OTS checksum: `C = sum_i (w-1 - m_i)`, big-endian over two
/// bytes. Increasing any message word lowers `C`, which (the encoding being strictly
/// increasing in each byte) forces some checksum chain backward — so the attack
/// provably finds nothing against this model.
pub struct CorrectChecksum;
impl ChecksumModel for CorrectChecksum {
    fn name(&self) -> &'static str {
        "correct"
    }
    fn checksum_bytes(&self, words: &[u8; DIGITS]) -> Vec<u8> {
        let c: usize = words.iter().map(|&w| 255 - w as usize).sum();
        vec![(c >> 8) as u8, c as u8]
    }
}

/// Direction bug: `C = sum_i m_i` instead of `sum_i (w-1 - m_i)`. The checksum now
/// *co-varies* with the message words, so it barely constrains the attacker — most
/// message-forgeable targets are forgeable outright.
pub struct SumChecksum;
impl ChecksumModel for SumChecksum {
    fn name(&self) -> &'static str {
        "sum"
    }
    fn checksum_bytes(&self, words: &[u8; DIGITS]) -> Vec<u8> {
        let c: usize = words.iter().map(|&w| w as usize).sum();
        vec![(c >> 8) as u8, c as u8]
    }
}

/// Padding/truncation bug: the checksum is computed correctly but only its low byte
/// is kept (the high byte is silently dropped). The high-order checksum chain
/// vanishes, so only the surviving low byte must stay monotone.
pub struct TruncatedChecksum;
impl ChecksumModel for TruncatedChecksum {
    fn name(&self) -> &'static str {
        "truncated"
    }
    fn checksum_bytes(&self, words: &[u8; DIGITS]) -> Vec<u8> {
        let c: usize = words.iter().map(|&w| 255 - w as usize).sum();
        vec![c as u8]
    }
}
