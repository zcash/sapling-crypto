//! Shared window tables for Sapling Pedersen hashing and MerkleCRH.
//!
//! Each generator has 21 nine-bit windows, initialized on first use. Merkle hashing
//! uses three generators (about 3 MiB); note commitments use four (about 4 MiB).
//! Initializing all six takes about 6 MiB. These figures include lookup entries
//! and padding corrections, but exclude allocator and container overhead.
//!
//! Tables use generators scaled by the inverse of eight in the scalar field.
//! Clearing the cofactor after accumulation restores the original hash and yields
//! a `SubgroupPoint` with three doublings, without a subgroup check or normalization.
//! Merkle callers retain projective output so batches can share one inversion.

use alloc::{boxed::Box, vec::Vec};
use ff::PrimeField;
use group::cofactor::CofactorGroup;
use jubjub::{AffineNielsPoint, ExtendedPoint, SubgroupPoint};
use lazy_static::lazy_static;

use crate::constants::{PEDERSEN_HASH_CHUNKS_PER_GENERATOR, PEDERSEN_HASH_GENERATORS};

use super::Personalization;

const PERSONALIZATION_BITS: usize = Personalization::BITS;

/// Cofactor of the Jubjub curve: the factor that `CofactorGroup::clear_cofactor`
/// (jubjub's `mul_by_cofactor`, three doublings) multiplies by. jubjub does not export it.
const COFACTOR: u64 = 8;

/// Bits per `u64` word of the packed Merkle input
const WORD_BITS: usize = u64::BITS as usize;

/// Low bits of each child read by the hash (bit 255 ignored, canonical or not)
pub(super) const CHILD_BITS: usize = bls12_381::Scalar::NUM_BITS as usize;

/// Personalization ‖ lhs ‖ rhs
const INPUT_BITS: usize = PERSONALIZATION_BITS + 2 * CHILD_BITS;

/// Input bits per Pedersen hash chunk
const CHUNK_BITS: usize = 3;

/// Doublings from one chunk's base to the next: the spec weights chunk `j` of a segment
/// by `2^(4(j-1))`, one bit more than [`CHUNK_BITS`], so chunk encodings never overlap.
const CHUNK_STEP_DOUBLINGS: usize = CHUNK_BITS + 1;

/// Bit `c` of a chunk `abc` (a = bit 0), which negates the chunk's encoding
const CHUNK_SIGN_BIT: usize = 1 << (CHUNK_BITS - 1);

const _: () = assert!(
    CHUNK_BITS == 3,
    "the Sapling chunk encoding is defined for 3-bit chunks"
);

/// 512 affine Niels entries per full window (48 KiB)
const WINDOW_CHUNKS: usize = 3;

pub(super) const WINDOW_BITS: usize = CHUNK_BITS * WINDOW_CHUNKS;
const WINDOWS_PER_GENERATOR: usize = PEDERSEN_HASH_CHUNKS_PER_GENERATOR / WINDOW_CHUNKS;

/// Input bits one generator covers, personalization included
#[cfg(test)]
pub(super) const SEGMENT_BITS: usize = PEDERSEN_HASH_CHUNKS_PER_GENERATOR * CHUNK_BITS;

/// Longest message the generators can hash, excluding the personalization bits
#[cfg(test)]
pub(super) const MAX_MESSAGE_BITS: usize =
    PEDERSEN_HASH_GENERATORS.len() * SEGMENT_BITS - PERSONALIZATION_BITS;

/// Merkle message: the low [`CHILD_BITS`] of each child
#[cfg(test)]
pub(super) const MERKLE_MESSAGE_BITS: usize = 2 * CHILD_BITS;

/// Note commitment message: the 64-bit value, then the 256-bit encodings of g_d and pk_d
#[cfg(test)]
pub(super) const NOTE_COMMITMENT_MESSAGE_BITS: usize = 64 + 2 * 256;

const _: () = assert!(
    PEDERSEN_HASH_CHUNKS_PER_GENERATOR % WINDOW_CHUNKS == 0,
    "windows do not cross generator boundaries"
);

/// Entries in one full window's lookup table
const WINDOW_ENTRIES: usize = 1 << WINDOW_BITS;

/// `u64` words holding the packed Merkle input
const INPUT_WORDS: usize = INPUT_BITS.div_ceil(WORD_BITS);

/// The packed Merkle input: personalization, then both children, little-endian
type InputWords = [u64; INPUT_WORDS];

/// The lookup tables of one generator, one per window
type GeneratorTables = [Window; WINDOWS_PER_GENERATOR];

/// One window of message bits, in message order
#[derive(Clone, Copy)]
struct WindowInput {
    /// The window's bits, little-endian; absent bits are zero
    value: usize,
    /// How many of the window's bits are present, from 1 to [`WINDOW_BITS`]
    bits: usize,
}

struct Window {
    entries: Box<[AffineNielsPoint; WINDOW_ENTRIES]>,
    /// `padding[c - 1]` is what `entries` adds for the absent chunks `c..` when only the
    /// first `c` chunks are present: the sum of their bases, since an absent chunk reads
    /// as `000` and `enc(000) = 1`.
    padding: [AffineNielsPoint; WINDOW_CHUNKS - 1],
}

/// Each generator is independent: initializing one never initializes another.
fn generator_tables(generator: usize) -> &'static GeneratorTables {
    lazy_static! {
        static ref G0: Box<GeneratorTables> = build_generator(0);
        static ref G1: Box<GeneratorTables> = build_generator(1);
        static ref G2: Box<GeneratorTables> = build_generator(2);
        static ref G3: Box<GeneratorTables> = build_generator(3);
        static ref G4: Box<GeneratorTables> = build_generator(4);
        static ref G5: Box<GeneratorTables> = build_generator(5);
    }
    const _: () = assert!(PEDERSEN_HASH_GENERATORS.len() == 6);
    match generator {
        0 => &G0,
        1 => &G1,
        2 => &G2,
        3 => &G3,
        4 => &G4,
        5 => &G5,
        _ => panic!("we don't have enough generators"),
    }
}

#[cfg(test)]
static INITIALIZED_GENERATORS: core::sync::atomic::AtomicUsize =
    core::sync::atomic::AtomicUsize::new(0);

/// `[COFACTOR^-1 mod r]G` for the given generator.
///
/// Every generator has order r, so `clear_cofactor` maps it back to `G`.
fn scaled_generator(generator: usize) -> ExtendedPoint {
    let inverse_cofactor = jubjub::Fr::from(COFACTOR).invert().unwrap();
    ExtendedPoint::from(PEDERSEN_HASH_GENERATORS[generator] * inverse_cofactor)
}

/// The scaled base of each chunk the generator covers, in message order
fn chunk_bases(generator: usize) -> impl Iterator<Item = ExtendedPoint> {
    core::iter::successors(Some(scaled_generator(generator)), |base| {
        Some((0..CHUNK_STEP_DOUBLINGS).fold(*base, |point, _| point.double()))
    })
    .take(PEDERSEN_HASH_CHUNKS_PER_GENERATOR)
}

fn build_generator(generator: usize) -> Box<GeneratorTables> {
    let mut bases = chunk_bases(generator);
    let tables = Box::new(core::array::from_fn(|_| {
        // `WINDOWS_PER_GENERATOR * WINDOW_CHUNKS` is exactly the number of chunks
        Window::new(&core::array::from_fn(|_| {
            bases.next().expect("one base per chunk")
        }))
    }));
    #[cfg(test)]
    INITIALIZED_GENERATORS.fetch_or(1 << generator, core::sync::atomic::Ordering::Relaxed);
    tables
}

impl Window {
    /// Builds the lookup table for one window of consecutive input chunks.
    ///
    /// - Inputs: `bases` holds the scaled base of each chunk, in input order.
    /// - Outputs: a table of [`WINDOW_ENTRIES`] points. Entry `i` is the sum over `k` of
    ///   `enc(m_k) · bases[k]`, where `m_k` is bits `CHUNK_BITS·k..CHUNK_BITS·(k + 1)` of `i`
    ///   and `enc` is the chunk encoding that [`encodings`] computes.
    fn new(bases: &[ExtendedPoint; WINDOW_CHUNKS]) -> Self {
        // Normalize the small set of digits first, so the larger table uses mixed additions.
        let mut digits: Vec<_> = bases.iter().flat_map(encodings).collect();
        let digits: Vec<_> = jubjub::batch_normalize(&mut digits)
            .map(|point| point.to_niels())
            .collect();
        // The table for the first `k + 1` chunks is one copy of the table for the first `k`
        // chunks per value of chunk `k`, each copy shifted by that value's multiple of the base.
        let mut points = digits.chunks_exact(1 << CHUNK_BITS).fold(
            vec![ExtendedPoint::identity()],
            |sums, digits| {
                digits
                    .iter()
                    .flat_map(|digit| sums.iter().map(move |sum| sum + digit))
                    .collect()
            },
        );
        // A missing chunk contributes nothing, unlike a present 000 chunk, which adds its base.
        // Padding for `c` present chunks is the sum of the bases of chunks `c..`.
        points.extend((1..WINDOW_CHUNKS).map(|present| {
            bases[present..]
                .iter()
                .fold(ExtendedPoint::identity(), |sum, base| sum + base)
        }));
        let mut entries: Vec<_> = jubjub::batch_normalize(&mut points)
            .map(|point| point.to_niels())
            .collect();
        let padding = core::array::from_fn(|i| entries[WINDOW_ENTRIES + i]);
        entries.truncate(WINDOW_ENTRIES);
        let Ok(entries) = entries.into_boxed_slice().try_into() else {
            unreachable!("one entry per window value");
        };
        Window { entries, padding }
    }
}

/// Evaluates windows in message order.
fn hash_windows(windows: impl IntoIterator<Item = WindowInput>) -> SubgroupPoint {
    let mut hash = ExtendedPoint::identity();
    for (w, WindowInput { value, bits }) in windows.into_iter().enumerate() {
        debug_assert!((1..=WINDOW_BITS).contains(&bits));
        debug_assert!(value < 1 << bits);
        let table = &generator_tables(w / WINDOWS_PER_GENERATOR)[w % WINDOWS_PER_GENERATOR];
        hash += table.entries[value];
        let chunks = bits.div_ceil(CHUNK_BITS);
        if chunks < WINDOW_CHUNKS {
            hash -= table.padding[chunks - 1];
        }
    }
    hash.clear_cofactor()
}

pub(super) fn hash<I>(personalization: Personalization, bits: I) -> SubgroupPoint
where
    I: IntoIterator<Item = bool>,
{
    let mut bits = personalization.get_bits().into_iter().chain(bits).fuse();
    hash_windows(core::iter::from_fn(|| {
        let mut value = 0;
        let mut len = 0;
        for bit in bits.by_ref().take(WINDOW_BITS) {
            value |= usize::from(bit) << len;
            len += 1;
        }
        (len != 0).then_some(WindowInput { value, bits: len })
    }))
}

/// `enc(abc) · base` for each chunk value `abc` (a = bit 0): `1 + a + 2b`, negated if `c`
fn encodings(base: &ExtendedPoint) -> [ExtendedPoint; 1 << CHUNK_BITS] {
    // `multiples[m]` = `(m + 1) · base`, for every magnitude `m` of the low bits `ab`
    let mut multiples = [*base; CHUNK_SIGN_BIT];
    for m in 1..CHUNK_SIGN_BIT {
        multiples[m] = multiples[m - 1] + base;
    }
    core::array::from_fn(|abc| match abc & CHUNK_SIGN_BIT {
        0 => multiples[abc & (CHUNK_SIGN_BIT - 1)],
        _ => -multiples[abc & (CHUNK_SIGN_BIT - 1)],
    })
}

/// `pedersen_hash(MerkleTree(depth), lhs[..CHILD_BITS] ‖ rhs[..CHILD_BITS])`, still projective
///
/// - Panics if `depth` >= [`Personalization::MERKLE_DEPTH_LIMIT`] (63), as
///   [`Personalization::MerkleTree`] does
pub(crate) fn merkle_hash_projective(
    depth: usize,
    lhs: &[u8; 32],
    rhs: &[u8; 32],
) -> ExtendedPoint {
    assert!(depth < Personalization::MERKLE_DEPTH_LIMIT);
    let mut words: InputWords = [0; INPUT_WORDS];
    words[0] = depth as u64;
    place_child(&mut words, lhs, PERSONALIZATION_BITS);
    place_child(&mut words, rhs, PERSONALIZATION_BITS + CHILD_BITS);

    hash_windows((0..INPUT_BITS).step_by(WINDOW_BITS).map(|at| {
        let bits = WINDOW_BITS.min(INPUT_BITS - at);
        WindowInput {
            value: window_bits(&words, at) & ((1 << bits) - 1),
            bits,
        }
    }))
    .into()
}

/// ORs `child`'s low [`CHILD_BITS`] little-endian bits into `words` from bit `at`
fn place_child(words: &mut InputWords, child: &[u8; 32], at: usize) {
    let (limbs, rest) = child.as_chunks::<{ core::mem::size_of::<u64>() }>();
    debug_assert!(rest.is_empty());
    for (i, limb) in limbs.iter().enumerate() {
        // Bits of this limb that fall below `CHILD_BITS`: all of them, except in the limb
        // that holds bit `CHILD_BITS`, and none after it.
        let kept = CHILD_BITS.saturating_sub(WORD_BITS * i).min(WORD_BITS);
        let limb = match kept {
            0 => 0,
            kept => u64::from_le_bytes(*limb) & (u64::MAX >> (WORD_BITS - kept)),
        };
        let (word, shift) = (
            (at + WORD_BITS * i) / WORD_BITS,
            (at + WORD_BITS * i) % WORD_BITS,
        );
        words[word] |= limb << shift;
        if shift > 0 {
            words[word + 1] |= limb >> (WORD_BITS - shift);
        }
    }
}

/// The [`WINDOW_BITS`] bits of `words` from bit `at`
fn window_bits(words: &InputWords, at: usize) -> usize {
    let (word, shift) = (at / WORD_BITS, at % WORD_BITS);
    let low = words[word] >> shift;
    let high = match shift + WINDOW_BITS > WORD_BITS {
        true => words[word + 1] << (WORD_BITS - shift),
        false => 0,
    };
    ((low | high) & ((1 << WINDOW_BITS) - 1)) as usize
}

#[cfg(test)]
mod tests {
    use core::mem::size_of;
    use group::Curve;
    use jubjub::{AffineNielsPoint, ExtendedPoint};
    use rand_core::{Rng, SeedableRng};
    use rand_xorshift::XorShiftRng;

    use super::{
        generator_tables, merkle_hash_projective as merkle_hash, CHILD_BITS, WINDOWS_PER_GENERATOR,
        WINDOW_BITS,
    };
    use crate::{
        constants::PEDERSEN_HASH_GENERATORS,
        pedersen_hash::{reference::pedersen_hash, Personalization},
    };

    const BYTE_BITS: usize = u8::BITS as usize;

    /// Flips the bit at index [`CHILD_BITS`], which the hash ignores
    fn flip_ignored_bit(child: &mut [u8; 32]) {
        child[CHILD_BITS / BYTE_BITS] ^= 1 << (CHILD_BITS % BYTE_BITS);
    }

    /// Every depth that `Personalization::MerkleTree` accepts
    const DEPTHS: core::ops::Range<usize> = 0..Personalization::MERKLE_DEPTH_LIMIT;

    #[test]
    fn cofactor_matches_clear_cofactor() {
        use group::cofactor::CofactorGroup;

        for (generator, expected) in PEDERSEN_HASH_GENERATORS.iter().enumerate() {
            assert_eq!(
                super::scaled_generator(generator).clear_cofactor(),
                *expected
            );
        }
    }

    #[test]
    fn personalization_bits_match_get_bits() {
        assert_eq!(
            Personalization::NoteCommitment.get_bits().len(),
            super::PERSONALIZATION_BITS
        );
        for depth in DEPTHS {
            assert_eq!(
                Personalization::MerkleTree(depth).get_bits().len(),
                super::PERSONALIZATION_BITS
            );
        }
    }

    /// Reference packs bit by bit through the unwindowed hash
    fn reference(depth: usize, lhs: &[u8; 32], rhs: &[u8; 32]) -> ExtendedPoint {
        let bits = |child: [u8; 32]| {
            (0..CHILD_BITS).map(move |at| (child[at / BYTE_BITS] >> (at % BYTE_BITS)) & 1 == 1)
        };
        pedersen_hash(
            Personalization::MerkleTree(depth),
            bits(*lhs).chain(bits(*rhs)),
        )
        .into()
    }

    #[test]
    fn merkle_hash_equals_pedersen_hash_at_every_depth_and_child_width() {
        let rng = &mut XorShiftRng::from_seed([7; 16]);
        let mut random = [0; 32];
        rng.fill_bytes(&mut random);
        // bls12_381 r − 1, largest canonical node
        let max_canonical = (-bls12_381::Scalar::one()).to_bytes();
        let mut children: [(&str, [u8; 32]); 5] = [
            ("zero", [0; 32]),
            ("low byte", [1; 32]),
            ("max canonical", max_canonical),
            ("all ones, bit 255 ignored", [0xff; 32]),
            ("random", random),
        ];

        for depth in DEPTHS {
            rng.fill_bytes(&mut children[4].1);
            for (lhs_name, lhs) in &children {
                for (rhs_name, rhs) in &children {
                    assert_eq!(
                        merkle_hash(depth, lhs, rhs).to_affine(),
                        reference(depth, lhs, rhs).to_affine(),
                        "depth {depth}, {lhs_name} ‖ {rhs_name}"
                    );
                }
            }
        }
    }

    #[test]
    fn merkle_hash_matches_reference_for_each_child_bit() {
        for depth in [DEPTHS.start, DEPTHS.end / 2, DEPTHS.end - 1] {
            for bit in 0..32 * BYTE_BITS {
                let mut child = [0; 32];
                child[bit / BYTE_BITS] = 1 << (bit % BYTE_BITS);
                for (lhs, rhs) in [(child, [0; 32]), ([0; 32], child)] {
                    assert_eq!(
                        merkle_hash(depth, &lhs, &rhs),
                        reference(depth, &lhs, &rhs),
                        "depth {depth}, bit {bit}"
                    );
                }
            }
        }
    }

    #[test]
    fn merkle_hash_matches_random_children_and_ignores_bit_255() {
        let rng = &mut XorShiftRng::from_seed([17; 16]);
        for depth in DEPTHS {
            for _ in 0..16 {
                let (mut lhs, mut rhs) = ([0; 32], [0; 32]);
                rng.fill_bytes(&mut lhs);
                rng.fill_bytes(&mut rhs);
                let expected = reference(depth, &lhs, &rhs);
                assert_eq!(merkle_hash(depth, &lhs, &rhs), expected);
                flip_ignored_bit(&mut lhs);
                assert_eq!(merkle_hash(depth, &lhs, &rhs), expected);
                flip_ignored_bit(&mut rhs);
                assert_eq!(merkle_hash(depth, &lhs, &rhs), expected);
            }
        }
    }

    #[test]
    fn table_payload_is_bounded_per_generator() {
        for generator in 0..PEDERSEN_HASH_GENERATORS.len() {
            let tables = generator_tables(generator);
            assert_eq!(tables.len(), WINDOWS_PER_GENERATOR);
            assert!(tables
                .iter()
                .all(|table| table.entries.len() == 1 << WINDOW_BITS));
            let bytes = tables
                .iter()
                .map(|table| table.entries.len() + table.padding.len())
                .sum::<usize>()
                * size_of::<AffineNielsPoint>();
            // Pinned on purpose: 21 windows × (512 entries + 2 padding) × 96-byte
            // `AffineNielsPoint`. A change here changes the documented memory figures.
            assert_eq!(bytes, 1_036_224);
        }
    }

    #[test]
    fn partial_windows_omit_absent_chunks() {
        use super::{chunk_bases, encodings, CHUNK_BITS, WINDOW_CHUNKS};

        let mut chunk_bases = chunk_bases(0);
        let bases: [_; WINDOW_CHUNKS] =
            core::array::from_fn(|_| chunk_bases.next().expect("one base per chunk"));
        let table = &generator_tables(0)[0];
        for bits in 1..=WINDOW_BITS {
            let chunks = bits.div_ceil(CHUNK_BITS);
            for value in 0..1 << bits {
                let expected = bases[..chunks].iter().enumerate().fold(
                    ExtendedPoint::identity(),
                    |sum, (chunk, base)| {
                        let digit = (value >> (CHUNK_BITS * chunk)) & ((1 << CHUNK_BITS) - 1);
                        sum + encodings(base)[digit]
                    },
                );
                let mut actual = ExtendedPoint::identity() + table.entries[value];
                if chunks < WINDOW_CHUNKS {
                    actual -= table.padding[chunks - 1];
                }
                assert_eq!(actual, expected, "{bits} bits, value {value}");
            }
        }
    }

    // Re-runs the test binary in a child process, which Miri cannot do.
    #[test]
    #[cfg_attr(miri, ignore)]
    fn tables_are_shared_and_initialized_per_generator() {
        extern crate std;
        use super::INITIALIZED_GENERATORS;
        use crate::pedersen_hash::pedersen_hash;
        use core::sync::atomic::Ordering;

        const CHILD: &str = "SAPLING_TABLE_INITIALIZATION_TEST";
        if std::env::var_os(CHILD).is_none() {
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "pedersen_hash::windowed::tests::tables_are_shared_and_initialized_per_generator",
                    "--nocapture",
                ])
                .env(CHILD, "1")
                .status()
                .unwrap();
            assert!(status.success());
            return;
        }

        use super::{MERKLE_MESSAGE_BITS, NOTE_COMMITMENT_MESSAGE_BITS, SEGMENT_BITS};

        // Bitmask of the generators a message of this many bits reaches
        let reached = |message_bits: usize| {
            (1 << (Personalization::BITS + message_bits).div_ceil(SEGMENT_BITS)) - 1
        };
        let initialized = || INITIALIZED_GENERATORS.load(Ordering::Relaxed);

        assert_eq!(initialized(), 0);
        let expected = merkle_hash(15, &[0; 32], &[0; 32]);
        assert_eq!(initialized(), reached(MERKLE_MESSAGE_BITS));
        let actual = pedersen_hash(
            Personalization::MerkleTree(15),
            [false; MERKLE_MESSAGE_BITS],
        );
        assert_eq!(ExtendedPoint::from(actual), expected);
        assert_eq!(initialized(), reached(MERKLE_MESSAGE_BITS));
        pedersen_hash(
            Personalization::NoteCommitment,
            [false; NOTE_COMMITMENT_MESSAGE_BITS],
        );
        assert_eq!(initialized(), reached(NOTE_COMMITMENT_MESSAGE_BITS));
        merkle_hash(0, &[0; 32], &[0; 32]);
        assert_eq!(initialized(), reached(NOTE_COMMITMENT_MESSAGE_BITS));
        pedersen_hash(
            Personalization::NoteCommitment,
            [false; super::MAX_MESSAGE_BITS],
        );
        assert_eq!(initialized(), (1 << PEDERSEN_HASH_GENERATORS.len()) - 1);
    }

    #[test]
    #[should_panic]
    fn merkle_hash_refuses_the_note_commitment_personalization() {
        merkle_hash(Personalization::MERKLE_DEPTH_LIMIT, &[0; 32], &[0; 32]);
    }
}
