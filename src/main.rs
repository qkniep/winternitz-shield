// Copyright (c) Quentin Kniep
// SPDX-License-Identifier: MIT

//! CLI for mitigating, analyzing, and demonstrating forgery risks in
//! checksum-less or misimplemented Winternitz one-time signature (W-OTS) schemes.
//!
//! The reusable pieces live in the `winternitz_shield` library; this binary
//! exposes them as five subcommands:
//! - `mitigate` — grind a hard-to-forge message under a configured W-OTS scheme.
//! - `test-vector` — print deterministic pubkey/signature vectors for a throwaway
//!   seed so you can verify your parameters match a target implementation.
//! - `analyze` — compute the forgery work of a specific message/digest or the
//!   exact difficulty distribution.
//! - `demo` — run a self-contained educational PoC on a freshly generated
//!   ephemeral keypair.
//! - `bench` — measure this machine's parallel candidate-hashing rate.

use std::fmt::Write as _;
use std::io::{self, BufRead};

use clap::{Parser, Subcommand, ValueEnum};
use rand::RngExt;

use winternitz_shield::analysis::Distribution;
use winternitz_shield::bench;
use winternitz_shield::checksum::ChecksumModel;
use winternitz_shield::estimate::{self, HASHES_PER_SEC};
use winternitz_shield::generator::Endian;
use winternitz_shield::scheme::{self, Direction, Scheme, SimKeypair, Wots};

/// Which (possibly buggy) checksum to model. See [`winternitz_shield::checksum`].
#[derive(Clone, Copy, Default, ValueEnum)]
enum Checksum {
    /// No checksum (classic naive W-OTS omission).
    #[default]
    Missing,
    /// Standard, correct W-OTS checksum — provably resists forgery.
    Correct,
    /// Direction bug: `C = sum(m_i)`.
    Sum,
    /// Padding/truncation bug: only the checksum's low byte is kept.
    Truncated,
}

fn checksum_model(kind: Checksum) -> Box<dyn ChecksumModel> {
    use winternitz_shield::checksum::{
        CorrectChecksum, MissingChecksum, SumChecksum, TruncatedChecksum,
    };
    match kind {
        Checksum::Missing => Box::new(MissingChecksum),
        Checksum::Correct => Box::new(CorrectChecksum),
        Checksum::Sum => Box::new(SumChecksum),
        Checksum::Truncated => Box::new(TruncatedChecksum),
    }
}

/// Scheme preset to start from; individual `--w/--top/--direction/--hash-len`
/// flags override its fields.
#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
enum Preset {
    /// Checksum-less base-256 W-OTS with reverse chains (w=256, top=256, dir=reverse).
    Checksumless,
    /// Classic W-OTS / RFC 8391 convention (w=256, top=255, dir=forward, correct checksum).
    Classic,
}

/// Byte order for the incrementing 64-bit counter in template mitigation mode.
#[derive(Clone, Copy, Default, ValueEnum)]
enum EndianArg {
    #[default]
    Little,
    Big,
}

impl From<EndianArg> for Endian {
    fn from(arg: EndianArg) -> Self {
        match arg {
            EndianArg::Little => Endian::Little,
            EndianArg::Big => Endian::Big,
        }
    }
}

/// Chain direction override.
#[derive(Clone, Copy, ValueEnum)]
enum DirectionArg {
    /// Sign word `k` with `k` hashes (classic W-OTS / RFC 8391).
    Forward,
    /// Sign word `k` with `top - k` hashes.
    Reverse,
}

/// Scheme selection shared across subcommands: an optional preset plus per-field
/// overrides. Absent a preset, defaults to `checksumless`.
#[derive(clap::Args)]
struct SchemeArgs {
    /// Scheme preset to start from (default: checksumless).
    #[arg(long, value_enum)]
    scheme: Option<Preset>,
    /// Override the alphabet size (a power of two in 2..=256).
    #[arg(long, value_name = "N")]
    w: Option<usize>,
    /// Override the chain top (public-key position).
    #[arg(long, value_name = "N")]
    top: Option<usize>,
    /// Override the chain direction (forward / reverse).
    #[arg(long, value_enum)]
    direction: Option<DirectionArg>,
    /// Override the chain hash length in bytes (1..=32).
    #[arg(long, value_name = "BYTES")]
    hash_len: Option<usize>,
}

impl SchemeArgs {
    /// Whether any non-default scheme or checksum override was requested.
    fn is_custom(&self, checksum: Option<Checksum>) -> bool {
        matches!(self.scheme, Some(Preset::Classic))
            || self.w.is_some()
            || self.top.is_some()
            || self.direction.is_some()
            || self.hash_len.is_some()
            || matches!(
                checksum,
                Some(Checksum::Correct | Checksum::Sum | Checksum::Truncated)
            )
    }

    /// Resolve to a concrete, validated scheme, applying overrides over the preset.
    fn resolve(&self, checksum: Option<Checksum>) -> Result<Wots, String> {
        let mut s = match self.scheme.unwrap_or(Preset::Checksumless) {
            Preset::Checksumless => Wots::checksumless(),
            Preset::Classic => Wots::classic(),
        };
        if let Some(w) = self.w {
            s.w = w;
        }
        if let Some(top) = self.top {
            s.top = top;
        }
        if let Some(d) = self.direction {
            s.direction = match d {
                DirectionArg::Forward => Direction::Forward,
                DirectionArg::Reverse => Direction::Reverse,
            };
        }
        if let Some(len) = self.hash_len {
            s.hash_len = len;
        }
        if let Some(cs) = checksum {
            s.checksum = checksum_model(cs);
        }
        s.validate()?;
        Ok(s)
    }
}

/// One-line description of a resolved scheme, echoed before acting on it.
fn describe(s: &Wots) -> String {
    let dir = match s.direction {
        Direction::Forward => "forward",
        Direction::Reverse => "reverse",
    };
    format!(
        "scheme: w={} top={} dir={dir} hash={}B checksum={}",
        s.w,
        s.top,
        s.hash_len,
        s.checksum.name(),
    )
}

#[derive(Parser)]
#[command(
    name = "winternitz-shield",
    about = "Mitigate, analyze, and demonstrate forgery risks in insecure Winternitz OTS schemes",
    version
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Grind a hard-to-forge message under a configured W-OTS scheme (mitigation).
    ///
    /// Supports three modes:
    /// 1. Template mode (`--prefix` / `--suffix` / `--start`): grinds `prefix || u64 || suffix`.
    /// 2. Pipe mode (`--stdin`): reads hex-encoded candidate messages (one per line) from stdin.
    /// 3. Default demo mode: grinds opaque random 32-byte messages.
    Mitigate {
        #[command(flatten)]
        scheme: SchemeArgs,
        /// Override the checksum model (`missing`, `correct`, `sum`, `truncated`).
        #[arg(long, value_enum)]
        checksum: Option<Checksum>,
        /// Target security level in bits (forgery work the attacker must beat).
        #[arg(long, default_value_t = 80.0)]
        security_level: f64,
        /// Optional cap on candidate messages to evaluate (default: unlimited until
        /// target security level is reached, or EOF in --stdin mode).
        #[arg(long, value_name = "N")]
        max_candidates: Option<u64>,
        /// Monte-Carlo samples for the checksum work (ignored without a checksum).
        #[arg(long, value_name = "N", default_value_t = 1_000_000)]
        samples: u64,
        /// Template mode: fixed prefix bytes (hex) placed before the incrementing u64 counter.
        #[arg(long, value_name = "HEX", conflicts_with = "stdin")]
        prefix: Option<String>,
        /// Template mode: fixed suffix bytes (hex) placed after the incrementing u64 counter.
        #[arg(long, value_name = "HEX", conflicts_with = "stdin")]
        suffix: Option<String>,
        /// Template mode: starting value for the incrementing u64 counter (default: 0).
        #[arg(long, value_name = "U64", conflicts_with = "stdin")]
        start: Option<u64>,
        /// Template mode: byte order of the u64 counter (`little` or `big`).
        #[arg(long, value_enum, default_value = "little", conflicts_with = "stdin")]
        endian: EndianArg,
        /// Pipe mode: read hex-encoded candidate messages (one per line) from stdin.
        #[arg(long)]
        stdin: bool,
    },
    /// Generate deterministic pubkey/signature test vectors on a throwaway seed to
    /// verify that your scheme parameters match a target W-OTS implementation.
    TestVector {
        /// Disposable master seed as literal text (no need to use a real secret key).
        #[arg(long, value_name = "STRING", group = "seed")]
        seed: Option<String>,
        /// Disposable master seed as raw bytes in hex (no need to use a real secret key).
        #[arg(long, value_name = "HEX", group = "seed")]
        seed_hex: Option<String>,
        /// Test message as literal text (defaults to "test").
        #[arg(long, value_name = "STRING", group = "msg")]
        message: Option<String>,
        /// Test message as raw bytes in hex.
        #[arg(long, value_name = "HEX", group = "msg")]
        msg_hex: Option<String>,
        /// Override the checksum model (`missing`, `correct`, `sum`, `truncated`).
        #[arg(long, value_enum)]
        checksum: Option<Checksum>,
        /// Print every chain (all message and checksum chains) instead of a compact summary.
        #[arg(long)]
        all: bool,
        #[command(flatten)]
        scheme: SchemeArgs,
    },
    /// Analyze forgery difficulty: pass one of --message / --msg-hex / --msg-hash
    /// for a single message, or omit all for the exact distribution over all messages.
    Analyze {
        /// The message that would be signed, as literal text (the scheme hashes it
        /// to digits). Omit every message form for the whole-distribution summary.
        #[arg(long, value_name = "STRING", group = "msg")]
        message: Option<String>,
        /// The message that would be signed, as raw bytes in hex (hashed to digits).
        #[arg(long, value_name = "HEX", group = "msg")]
        msg_hex: Option<String>,
        /// Hex of the 32-byte message hash (keccak256 digest) the scheme signs,
        /// used directly as the digits without hashing again.
        #[arg(long, value_name = "HEX", group = "msg")]
        msg_hash: Option<String>,
        /// Override the checksum model (`missing`, `correct`, `sum`, `truncated`).
        #[arg(long, value_enum)]
        checksum: Option<Checksum>,
        /// Monte-Carlo samples for the checksum analysis (ignored for `missing`).
        #[arg(long, value_name = "N", default_value_t = 10_000_000)]
        samples: u64,
        #[command(flatten)]
        scheme: SchemeArgs,
    },
    /// Run a self-contained educational forgery PoC on a freshly generated ephemeral
    /// keypair (never accepts external signatures, keys, or target digests).
    Demo {
        /// Model a chosen-message scenario: sign the easiest of N random candidates,
        /// then attempt a forgery on a distinct toy message.
        #[arg(long, value_name = "N", default_value_t = 65_536)]
        chosen_messages: u64,
        /// Cap on candidate toy hashes to grind while searching for a forgery.
        #[arg(long, value_name = "N", default_value_t = 1_000_000_000)]
        max_hashes: u64,
        /// Override the checksum model (`missing`, `correct`, `sum`, `truncated`).
        #[arg(long, value_enum)]
        checksum: Option<Checksum>,
        #[command(flatten)]
        scheme: SchemeArgs,
    },
    /// Measure this machine's parallel candidate-hashing rate.
    Bench {
        /// Number of candidate hashes to time.
        #[arg(long, default_value_t = 50_000_000)]
        samples: u64,
    },
}

fn main() {
    match Cli::parse().command {
        Command::Mitigate {
            scheme,
            checksum,
            security_level,
            max_candidates,
            samples,
            prefix,
            suffix,
            start,
            endian,
            stdin,
        } => {
            if max_candidates == Some(0) {
                fail("--max-candidates must be at least 1");
            }
            if !security_level.is_finite() || security_level < 0.0 {
                fail("--security-level must be a finite non-negative number");
            }
            let s = scheme.resolve(checksum).unwrap_or_else(|e| fail(&e));
            let msg_chains = s.message_words(&[]).len();
            let has_checksum = scheme::num_chains(&s) > msg_chains;
            if has_checksum && samples == 0 {
                fail("--samples must be at least 1 when a checksum is enabled");
            }
            if !has_checksum {
                let max_bits = msg_chains as f64 * (s.w() as f64).log2();
                if security_level > max_bits {
                    fail(&format!(
                        "--security-level {security_level} exceeds the theoretical maximum of {max_bits:.0} bits for this checksum-less scheme"
                    ));
                }
            }
            println!("{}", describe(&s));
            if stdin {
                mitigate_stdin(&s, security_level, max_candidates, samples);
            } else if prefix.is_some() || suffix.is_some() || start.is_some() {
                let prefix_bytes = prefix.map(|h| parse_hex(&h)).unwrap_or_default();
                let suffix_bytes = suffix.map(|h| parse_hex(&h)).unwrap_or_default();
                let start_val = start.unwrap_or(0);
                mitigate_template(
                    &s,
                    prefix_bytes,
                    suffix_bytes,
                    start_val,
                    endian.into(),
                    security_level,
                    max_candidates,
                    samples,
                );
            } else {
                mitigate_random(&s, security_level, max_candidates, samples);
            }
        }
        Command::TestVector {
            seed,
            seed_hex,
            message,
            msg_hex,
            checksum,
            all,
            scheme,
        } => {
            let s = scheme.resolve(checksum).unwrap_or_else(|e| fail(&e));
            let seed_bytes = match (seed, seed_hex) {
                (Some(text), None) => text.into_bytes(),
                (None, Some(h)) => parse_hex(&h),
                (None, None) => b"winternitz-shield-test-seed".to_vec(),
                (Some(_), Some(_)) => unreachable!("clap rejects both seed forms"),
            };
            let msg_bytes = signed_message(message, msg_hex).unwrap_or_else(|| b"test".to_vec());
            println!("{}", describe(&s));
            run_test_vector(&s, &seed_bytes, &msg_bytes, all);
        }
        Command::Analyze {
            message,
            msg_hex,
            msg_hash,
            checksum,
            samples,
            scheme,
        } => {
            let s = scheme.resolve(checksum).unwrap_or_else(|e| fail(&e));
            let has_checksum = scheme::num_chains(&s) > s.message_words(&[]).len();
            if has_checksum && samples == 0 {
                fail("--samples must be at least 1 when a checksum is enabled");
            }
            let custom = scheme.is_custom(checksum);
            match signed_input(message, msg_hex, msg_hash) {
                Some(input) => {
                    println!("{}", describe(&s));
                    analyze_scheme(&s, &input, samples);
                }
                None if custom => {
                    println!("{}", describe(&s));
                    let mut digest = [0u8; scheme::DIGITS];
                    rand::rng().fill(&mut digest);
                    analyze_scheme(&s, &SignedInput::Digest(digest), samples);
                }
                None => analyze_distribution(),
            }
        }
        Command::Demo {
            chosen_messages,
            max_hashes,
            checksum,
            scheme,
        } => {
            if chosen_messages == 0 {
                fail("--chosen-messages must be at least 1");
            }
            let s = scheme.resolve(checksum).unwrap_or_else(|e| fail(&e));
            println!("{}", describe(&s));
            run_demo(&s, chosen_messages, max_hashes);
        }
        Command::Bench { samples } => {
            if samples == 0 {
                fail("--samples must be at least 1");
            }
            run_bench(samples);
        }
    }
}

// --------------------------------------------------------------------------- //
// signed input
// --------------------------------------------------------------------------- //

enum SignedInput {
    Message(Vec<u8>),
    Digest([u8; scheme::DIGITS]),
}

fn signed_message(message: Option<String>, msg_hex: Option<String>) -> Option<Vec<u8>> {
    match (message, msg_hex) {
        (Some(text), None) => Some(text.into_bytes()),
        (None, Some(h)) => Some(parse_hex(&h)),
        (None, None) => None,
        (Some(_), Some(_)) => unreachable!("clap rejects more than one message form"),
    }
}

fn signed_input(
    message: Option<String>,
    msg_hex: Option<String>,
    msg_hash: Option<String>,
) -> Option<SignedInput> {
    match msg_hash {
        Some(h) => Some(SignedInput::Digest(parse_hex32(&h))),
        None => signed_message(message, msg_hex).map(SignedInput::Message),
    }
}

// --------------------------------------------------------------------------- //
// mitigate
// --------------------------------------------------------------------------- //

fn print_mitigation_result(
    work: f64,
    candidates: u64,
    reached_target: bool,
    security_level: f64,
    message: &[u8],
) {
    if reached_target {
        println!("reached W = {work:.1} bits after {candidates} candidates");
    } else {
        println!(
            "exhausted {candidates} candidates; best is W = {work:.1} bits (below {security_level:.0})"
        );
    }
    println!("chosen message  : {}", hex(message));
    println!(
        "expected attacker effort at {:.0} MH/s: {}",
        HASHES_PER_SEC / 1e6,
        estimate::format_work(work),
    );
}

fn mitigate_random(s: &dyn Scheme, security_level: f64, max_candidates: Option<u64>, samples: u64) {
    eprintln!(
        "note: grinding opaque random 32-byte messages. For real messages, use\n\
         --prefix/--suffix/--start (template mode), --stdin (pipe mode), or call\n\
         `winternitz_shield::harden` from Rust.\n"
    );
    match max_candidates {
        Some(n) => {
            println!("grinding up to {n} messages for >= {security_level:.0}-bit security...")
        }
        None => println!("grinding messages for >= {security_level:.0}-bit security..."),
    }
    let result = scheme::harden_random(
        s,
        security_level,
        max_candidates.unwrap_or(u64::MAX),
        samples,
    );
    print_mitigation_result(
        result.work,
        result.candidates,
        result.reached_target,
        security_level,
        &result.message,
    );
}

#[allow(clippy::too_many_arguments)]
fn mitigate_template(
    s: &dyn Scheme,
    prefix: Vec<u8>,
    suffix: Vec<u8>,
    start: u64,
    endian: Endian,
    security_level: f64,
    max_candidates: Option<u64>,
    samples: u64,
) {
    let prefix_len = prefix.len();
    match max_candidates {
        Some(n) => println!(
            "grinding up to {n} template messages (u64 starting at {start}) for >= {security_level:.0}-bit security..."
        ),
        None => println!(
            "grinding template messages (u64 starting at {start}) for >= {security_level:.0}-bit security..."
        ),
    }
    let result = scheme::harden_template(
        s,
        &prefix,
        &suffix,
        start,
        endian,
        security_level,
        max_candidates.unwrap_or(u64::MAX),
        samples,
    );
    let counter_bytes: [u8; 8] = result.message[prefix_len..prefix_len + 8]
        .try_into()
        .expect("template always contains 8-byte counter");
    let winning_counter = endian.from_bytes(counter_bytes);
    print_mitigation_result(
        result.work,
        result.candidates,
        result.reached_target,
        security_level,
        &result.message,
    );
    println!("chosen counter  : {winning_counter}");
}

fn mitigate_stdin(s: &dyn Scheme, security_level: f64, max_candidates: Option<u64>, samples: u64) {
    match max_candidates {
        Some(n) => println!(
            "reading up to {n} hex-encoded candidate messages from stdin for >= {security_level:.0}-bit security..."
        ),
        None => println!(
            "reading hex-encoded candidate messages from stdin for >= {security_level:.0}-bit security..."
        ),
    }
    let table = scheme::per_word_work_table(s);
    let has_checksum = scheme::num_chains(s) > s.message_words(&[]).len();
    let limit = max_candidates.unwrap_or(u64::MAX);
    let stdin = io::stdin();
    let mut best: Option<(u64, Vec<u8>, f64)> = None;
    let mut evaluated = 0u64;

    for (idx, line) in stdin.lock().lines().enumerate() {
        if evaluated >= limit {
            break;
        }
        let line = line.unwrap_or_else(|e| fail(&format!("failed reading stdin: {e}")));
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let msg = parse_hex(trimmed);
        evaluated += 1;
        let words = s.message_words(&msg);
        let msg_bits: f64 = words.iter().map(|&x| table[x as usize]).sum();
        let w = if has_checksum {
            match scheme::conditional_pass_rate(s, &words, samples) {
                0.0 => f64::INFINITY,
                rate => msg_bits - rate.log2(),
            }
        } else {
            msg_bits
        };
        if best.as_ref().is_none_or(|(_, _, bw)| w > *bw) {
            best = Some((idx as u64 + 1, msg, w));
        }
        if w >= security_level {
            break;
        }
    }

    let (line_no, message, work) = best.unwrap_or_else(|| fail("no candidate messages on stdin"));
    print_mitigation_result(
        work,
        evaluated,
        work >= security_level,
        security_level,
        &message,
    );
    println!("chosen line     : {line_no}");
}

// --------------------------------------------------------------------------- //
// test-vector
// --------------------------------------------------------------------------- //

fn concat_digest(elems: &[Vec<u8>]) -> [u8; 32] {
    let total: usize = elems.iter().map(Vec::len).sum();
    let mut buf = Vec::with_capacity(total);
    for e in elems {
        buf.extend_from_slice(e);
    }
    scheme::digits(&buf)
}

fn run_test_vector(s: &dyn Scheme, seed: &[u8], message: &[u8], all: bool) {
    let kp = SimKeypair::from_master_seed(s, seed);
    let pk = kp.pubkey(s);
    let msg_words = s.message_words(message);
    let counts = scheme::chain_counts_from_words(s, &msg_words);
    let sig = kp.sign(s, &counts);
    assert_eq!(scheme::recover(s, &sig, &counts), pk);

    let msg_chains = msg_words.len();
    let cs_chains = counts.len() - msg_chains;
    let pk_digest = concat_digest(&pk);
    let sig_digest = concat_digest(&sig);

    println!(
        "chains          : {} ({msg_chains} message + {cs_chains} checksum)",
        counts.len()
    );
    println!("message ({} B)   : {}", message.len(), hex(message));
    println!(
        "pubkey digest   : {}  (keccak256 of pk_0 || ...)",
        hex(&pk_digest)
    );
    println!(
        "sig digest      : {}  (keccak256 of sig_0 || ...)",
        hex(&sig_digest)
    );

    let print_chain = |i: usize| {
        let role = if i < msg_chains {
            format!("msg[{i}]")
        } else {
            format!("csum[{}]", i - msg_chains)
        };
        println!(
            "\nchain {i:>2} ({role}, count={}):\n  seed  : {}\n  sig   : {}\n  pubkey: {}",
            counts[i],
            hex(&kp.secret()[i]),
            hex(&sig[i]),
            hex(&pk[i]),
        );
    };

    if all {
        for i in 0..counts.len() {
            print_chain(i);
        }
    } else {
        print_chain(0);
        if cs_chains > 0 {
            print_chain(msg_chains);
        }
        println!("\n(pass --all to print all {} chains)", counts.len());
    }

    println!(
        "\nCross-check: sign the same message with the same chain seeds in your target\n\
         implementation and verify pubkey/sig digests match. If the digests differ,\n\
         pass --all to distinguish chain-order differences (e.g. checksum prepended vs.\n\
         appended) from parameter mismatches (direction, top, w, or checksum formula)."
    );
}

// --------------------------------------------------------------------------- //
// analyze
// --------------------------------------------------------------------------- //

fn scheme_words(s: &dyn Scheme, input: &SignedInput) -> Vec<u8> {
    match input {
        SignedInput::Message(m) => s.message_words(m),
        SignedInput::Digest(d) => scheme::words_from_digest(s, d),
    }
}

fn analyze_scheme(s: &dyn Scheme, input: &SignedInput, samples: u64) {
    match input {
        SignedInput::Message(m) => println!("message ({} bytes): {}", m.len(), hex(m)),
        SignedInput::Digest(d) => println!("digits           : {}", hex(d)),
    }
    let words = scheme_words(s, input);
    let msg_bits = scheme::message_work_from_words(s, &words);
    println!("words            : {} base-{} words", words.len(), s.w());
    println!("message-words W  : {msg_bits:.1} bits");

    let total = scheme::work_from_words(s, &words, samples);
    if total.is_infinite() {
        println!("checksum blocked all sampled targets => unforgeable (sound checksum)");
        return;
    }
    if total > msg_bits + 1e-9 {
        println!("checksum adds    : {:.1} bits", total - msg_bits);
    }
    println!("forgery work     : W = {total:.1} bits  (difficulty D = 2^{total:.1})");
    println!(
        "expected attacker effort at {:.0} MH/s: {}",
        HASHES_PER_SEC / 1e6,
        estimate::format_work(total),
    );
}

fn analyze_distribution() {
    let dist = Distribution::compute();
    let p10 = dist.quantile(0.10);
    let p50 = dist.quantile(0.50);
    let p90 = dist.quantile(0.90);
    let best = dist.quantile(1.0 - 0.5_f64.powf(1.0 / 65536.0));

    println!("forgery work W = log2(D) over known messages (base-256, no checksum):");
    for (label, w) in [
        ("lucky   (p10)", p10),
        ("typical (p50)", p50),
        ("unlucky (p90)", p90),
        ("chosen  (best of 2^16)", best),
    ] {
        println!("  {label:<24}: W = {w:5.1}  ({})", estimate::format_work(w));
    }
    println!("mitigation: candidates to grind for a given median security level:");
    for sec in [70.0, 80.0, 90.0] {
        let m = dist.msgs_for_level(sec, 0.5);
        println!(
            "  {sec:.0} bits : {m:.2e} candidates  ({})",
            estimate::format_secs(m / HASHES_PER_SEC),
        );
    }
}

// --------------------------------------------------------------------------- //
// demo (self-contained ephemeral PoC)
// --------------------------------------------------------------------------- //

fn run_demo(s: &dyn Scheme, chosen_messages: u64, max_hashes: u64) {
    println!(
        "running self-contained ephemeral-key PoC (chosen-message best of {chosen_messages})..."
    );
    let res = scheme::run_ephemeral_demo(s, chosen_messages, max_hashes);
    println!("signed message  : {}", hex(&res.signed_message));
    println!(
        "message-words W : {:.1} bits  (expected effort {})",
        res.message_work,
        estimate::format_work(res.message_work),
    );
    match res.forged_message {
        Some(target) => {
            println!(
                "\nFORGED a valid signature on a different toy message in {:.1?} (verified against ephemeral pubkey)",
                res.elapsed
            );
            println!("forged message  : {}", hex(&target));
        }
        None => {
            println!(
                "\nno forgeable message found within {max_hashes} candidates ({:.1?}).",
                res.elapsed
            );
            println!(
                "for a sound checksum (e.g. --scheme classic), no forgery exists at any budget."
            );
        }
    }
}

// --------------------------------------------------------------------------- //
// bench
// --------------------------------------------------------------------------- //

fn run_bench(samples: u64) {
    println!("hashing {samples} candidate messages across all cores...");
    let rate = bench::hashes_per_sec(samples);
    println!("rate: {:.1} MH/s ({rate:.3e} hashes/sec)", rate / 1e6);
    println!(
        "(the built-in estimate assumes {:.0} MH/s)",
        HASHES_PER_SEC / 1e6
    );
}

// --------------------------------------------------------------------------- //
// helpers
// --------------------------------------------------------------------------- //

fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        write!(s, "{b:02x}").unwrap();
    }
    s
}

fn parse_hex(s: &str) -> Vec<u8> {
    let s = s.strip_prefix("0x").unwrap_or(s);
    if !s.len().is_multiple_of(2) {
        fail("hex string must have an even number of digits");
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap_or_else(|_| fail("invalid hex digit")))
        .collect()
}

fn parse_hex32(s: &str) -> [u8; 32] {
    let bytes = parse_hex(s);
    bytes
        .try_into()
        .unwrap_or_else(|v: Vec<u8>| fail(&format!("expected 32 bytes, got {}", v.len())))
}

fn fail(msg: &str) -> ! {
    eprintln!("error: {msg}");
    std::process::exit(1);
}
