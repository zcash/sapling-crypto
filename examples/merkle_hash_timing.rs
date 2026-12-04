//! Measure first-call latency, including lazy initialization, separately from warm hashing.
//!
//! Run each workload in a fresh process, using the same example source when comparing revisions:
//!
//! ```sh
//! cargo run --locked --release --example merkle_hash_timing -- merkle
//! cargo run --locked --release --example merkle_hash_timing -- note
//! cargo run --locked --release --example merkle_hash_timing -- mixed-merkle-first
//! cargo run --locked --release --example merkle_hash_timing -- mixed-note-first
//! ```
//!
//! The mixed workloads hash one Merkle node and one note-commitment message per iteration.
//! They measure table reuse, not the complete randomized note commitment operation.
//! Record the CPU, Rust version, revision and features alongside results. Compare
//! several fresh runs; these one-shot timings are sensitive to system load.
//! Use Criterion for steady-state comparisons.

use std::{hint::black_box, time::Instant};

use sapling_crypto::{
    merkle_hash,
    pedersen_hash::{pedersen_hash, Personalization},
};

/// Note commitment message: 64-bit value, then the 256-bit encodings of g_d and pk_d
const NOTE_COMMITMENT_MESSAGE_BITS: usize = 64 + 2 * 256;

fn main() {
    let mode = std::env::args().nth(1).unwrap_or_else(|| "merkle".into());
    assert!(
        ["merkle", "note", "mixed-merkle-first", "mixed-note-first"].contains(&mode.as_str()),
        "expected merkle, note, mixed-merkle-first or mixed-note-first"
    );
    let (lhs, rhs) = ([0x55; 32], [0xaa; 32]);
    let note: [bool; NOTE_COMMITMENT_MESSAGE_BITS] = core::array::from_fn(|i| i % 3 == 0);
    let merkle = || {
        black_box(merkle_hash(15, black_box(&lhs), black_box(&rhs)));
    };
    let note = || {
        black_box(pedersen_hash(
            Personalization::NoteCommitment,
            black_box(&note).iter().copied(),
        ));
    };
    let hash = || match mode.as_str() {
        "merkle" => merkle(),
        "note" => note(),
        "mixed-merkle-first" => {
            merkle();
            note();
        }
        "mixed-note-first" => {
            note();
            merkle();
        }
        _ => unreachable!(),
    };
    let start = Instant::now();
    hash();
    let first = start.elapsed();

    let iterations = 1000;
    let start = Instant::now();
    for _ in 0..iterations {
        hash();
    }
    let warm = start.elapsed() / iterations;

    println!("workload: {mode}");
    println!("first iteration, including initialization: {first:?}");
    println!("warm iteration, mean of {iterations}: {warm:?}");
}
