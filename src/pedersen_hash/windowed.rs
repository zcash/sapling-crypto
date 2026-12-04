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

const PERSONALIZATION_BITS: usize = 6;

/// Low bits of each child read by the hash (bit 255 ignored, canonical or not)
const CHILD_BITS: usize = bls12_381::Scalar::NUM_BITS as usize;

/// Personalization ‖ lhs ‖ rhs
const INPUT_BITS: usize = PERSONALIZATION_BITS + 2 * CHILD_BITS;

/// Input bits per Pedersen hash chunk
const CHUNK_BITS: usize = 3;

/// 512 affine Niels entries per full window (48 KiB)
const WINDOW_CHUNKS: usize = 3;

const WINDOW_BITS: usize = CHUNK_BITS * WINDOW_CHUNKS;
const WINDOWS_PER_GENERATOR: usize = PEDERSEN_HASH_CHUNKS_PER_GENERATOR / WINDOW_CHUNKS;

const _: () = assert!(
    PEDERSEN_HASH_CHUNKS_PER_GENERATOR % WINDOW_CHUNKS == 0,
    "windows do not cross generator boundaries"
);

struct Window {
    entries: Box<[AffineNielsPoint]>,
    /// Contributions of absent chunks when only one or two chunks are present.
    padding: [AffineNielsPoint; WINDOW_CHUNKS - 1],
}

/// Each generator is independent: initializing one never initializes another.
fn generator_tables(generator: usize) -> &'static [Window] {
    lazy_static! {
        static ref G0: Box<[Window]> = build_generator(0);
        static ref G1: Box<[Window]> = build_generator(1);
        static ref G2: Box<[Window]> = build_generator(2);
        static ref G3: Box<[Window]> = build_generator(3);
        static ref G4: Box<[Window]> = build_generator(4);
        static ref G5: Box<[Window]> = build_generator(5);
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

fn build_generator(generator: usize) -> Box<[Window]> {
    // Every generator has order r, so [8]([8^-1]G) = G.
    let inverse_cofactor = jubjub::Fr::from(8).invert().unwrap();
    let mut next = ExtendedPoint::from(PEDERSEN_HASH_GENERATORS[generator] * inverse_cofactor);
    let tables = (0..WINDOWS_PER_GENERATOR)
        .map(|_| {
            let bases = core::array::from_fn(|_| {
                let base = next;
                next = next.double().double().double().double();
                base
            });
            sums(&bases)
        })
        .collect();
    #[cfg(test)]
    INITIALIZED_GENERATORS.fetch_or(1 << generator, core::sync::atomic::Ordering::Relaxed);
    tables
}

/// Builds the lookup table for one window of consecutive input chunks.
///
/// - Inputs: `bases` holds the scaled base of each chunk, in input order.
/// - Outputs: a table of `8^WINDOW_CHUNKS` points. Entry `i` is the sum over `k` of
///   `enc(m_k) · bases[k]`, where `m_k` is bits `3k..3k + 3` of `i` and `enc` is the chunk
///   encoding that [`encodings`] computes.
fn sums(bases: &[ExtendedPoint; WINDOW_CHUNKS]) -> Window {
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
    points.extend([bases[1] + bases[2], bases[2]]);
    let mut entries: Vec<_> = jubjub::batch_normalize(&mut points)
        .map(|point| point.to_niels())
        .collect();
    let padding = [entries[1 << WINDOW_BITS], entries[(1 << WINDOW_BITS) + 1]];
    entries.truncate(1 << WINDOW_BITS);
    Window {
        entries: entries.into_boxed_slice(),
        padding,
    }
}

/// Evaluates windows in message order. Each item is (little-endian value, bit length).
fn hash_windows(windows: impl IntoIterator<Item = (usize, usize)>) -> SubgroupPoint {
    let mut hash = ExtendedPoint::identity();
    for (w, (value, bits)) in windows.into_iter().enumerate() {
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
        (len != 0).then_some((value, len))
    }))
}

/// `enc(abc) · base` for each chunk value `abc` (a = bit 0): `1 + a + 2b`, negated if `c`
fn encodings(base: &ExtendedPoint) -> [ExtendedPoint; 1 << CHUNK_BITS] {
    let multiples = [
        *base,
        base.double(),
        base.double() + base,
        base.double().double(),
    ];
    core::array::from_fn(|abc| match abc & 4 {
        0 => multiples[abc & 3],
        _ => -multiples[abc & 3],
    })
}

/// `pedersen_hash(MerkleTree(depth), lhs[..CHILD_BITS] ‖ rhs[..CHILD_BITS])`, still projective
///
/// - Panics if `depth` >= 63 (same as [`super::Personalization::MerkleTree`])
pub(crate) fn merkle_hash(depth: usize, lhs: &[u8; 32], rhs: &[u8; 32]) -> ExtendedPoint {
    // all-ones = `Personalization::NoteCommitment`
    assert!(depth < (1 << PERSONALIZATION_BITS) - 1);
    let mut words = [0u64; INPUT_BITS.div_ceil(64)];
    words[0] = depth as u64;
    place_child(&mut words, lhs, PERSONALIZATION_BITS);
    place_child(&mut words, rhs, PERSONALIZATION_BITS + CHILD_BITS);

    hash_windows((0..INPUT_BITS).step_by(WINDOW_BITS).map(|at| {
        let bits = WINDOW_BITS.min(INPUT_BITS - at);
        (window_bits(&words, at) & ((1 << bits) - 1), bits)
    }))
    .into()
}

/// ORs `child`'s low [`CHILD_BITS`] little-endian bits into `words` from bit `at`
fn place_child(words: &mut [u64], child: &[u8; 32], at: usize) {
    let (limbs, _) = child.as_chunks::<8>();
    for (i, limb) in limbs.iter().enumerate() {
        let limb = u64::from_le_bytes(*limb);
        let limb = match i {
            3 => limb & (u64::MAX >> (256 - CHILD_BITS)),
            _ => limb,
        };
        let (word, shift) = ((at + 64 * i) / 64, (at + 64 * i) % 64);
        words[word] |= limb << shift;
        if shift > 0 {
            words[word + 1] |= limb >> (64 - shift);
        }
    }
}

/// The [`WINDOW_BITS`] bits of `words` from bit `at`
fn window_bits(words: &[u64], at: usize) -> usize {
    let (word, shift) = (at / 64, at % 64);
    let low = words[word] >> shift;
    let high = match shift + WINDOW_BITS > 64 {
        true => words[word + 1] << (64 - shift),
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

    use super::{generator_tables, merkle_hash, CHILD_BITS, WINDOWS_PER_GENERATOR, WINDOW_BITS};
    use crate::pedersen_hash::{reference::pedersen_hash, Personalization};

    /// Reference packs bit by bit through the unwindowed hash
    fn reference(depth: usize, lhs: &[u8; 32], rhs: &[u8; 32]) -> ExtendedPoint {
        let bits =
            |child: [u8; 32]| (0..CHILD_BITS).map(move |at| (child[at / 8] >> (at % 8)) & 1 == 1);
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
        let max_canonical: [u8; 32] = [
            0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xfe, 0x5b, 0xfe, 0xff, 0x02, 0xa4,
            0xbd, 0x53, 0x05, 0xd8, 0xa1, 0x09, 0x08, 0xd8, 0x39, 0x33, 0x48, 0x7d, 0x9d, 0x29,
            0x53, 0xa7, 0xed, 0x73,
        ];
        let mut children: [(&str, [u8; 32]); 5] = [
            ("zero", [0; 32]),
            ("low byte", [1; 32]),
            ("max canonical", max_canonical),
            ("all ones, bit 255 ignored", [0xff; 32]),
            ("random", random),
        ];

        for depth in 0..63 {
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
        for depth in [0, 31, 62] {
            for bit in 0..256 {
                let mut child = [0; 32];
                child[bit / 8] = 1 << (bit % 8);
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
        for depth in 0..63 {
            for _ in 0..16 {
                let (mut lhs, mut rhs) = ([0; 32], [0; 32]);
                rng.fill_bytes(&mut lhs);
                rng.fill_bytes(&mut rhs);
                let expected = reference(depth, &lhs, &rhs);
                assert_eq!(merkle_hash(depth, &lhs, &rhs), expected);
                lhs[31] ^= 0x80;
                assert_eq!(merkle_hash(depth, &lhs, &rhs), expected);
                rhs[31] ^= 0x80;
                assert_eq!(merkle_hash(depth, &lhs, &rhs), expected);
            }
        }
    }

    #[test]
    fn table_payload_is_bounded_per_generator() {
        for generator in 0..6 {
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
            assert_eq!(bytes, 1_036_224);
        }
    }

    #[test]
    fn partial_windows_omit_absent_chunks() {
        use super::{encodings, CHUNK_BITS, WINDOW_CHUNKS};
        use crate::constants::PEDERSEN_HASH_GENERATORS;

        let mut next = ExtendedPoint::from(
            PEDERSEN_HASH_GENERATORS[0] * jubjub::Fr::from(8).invert().unwrap(),
        );
        let bases: [_; WINDOW_CHUNKS] = core::array::from_fn(|_| {
            let base = next;
            next = next.double().double().double().double();
            base
        });
        let table = &generator_tables(0)[0];
        for bits in 1..=WINDOW_BITS {
            let chunks = bits.div_ceil(CHUNK_BITS);
            for value in 0..1 << bits {
                let expected = bases[..chunks]
                    .iter()
                    .enumerate()
                    .fold(ExtendedPoint::identity(), |sum, (chunk, base)| {
                        sum + encodings(base)[(value >> (CHUNK_BITS * chunk)) & 7]
                    });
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

        assert_eq!(INITIALIZED_GENERATORS.load(Ordering::Relaxed), 0);
        let expected = merkle_hash(15, &[0; 32], &[0; 32]);
        assert_eq!(INITIALIZED_GENERATORS.load(Ordering::Relaxed), 0b000111);
        let actual = pedersen_hash(Personalization::MerkleTree(15), [false; 510]);
        assert_eq!(ExtendedPoint::from(actual), expected);
        assert_eq!(INITIALIZED_GENERATORS.load(Ordering::Relaxed), 0b000111);
        pedersen_hash(Personalization::NoteCommitment, [false; 576]);
        assert_eq!(INITIALIZED_GENERATORS.load(Ordering::Relaxed), 0b001111);
        merkle_hash(0, &[0; 32], &[0; 32]);
        assert_eq!(INITIALIZED_GENERATORS.load(Ordering::Relaxed), 0b001111);
        pedersen_hash(Personalization::NoteCommitment, [false; 1128]);
        assert_eq!(INITIALIZED_GENERATORS.load(Ordering::Relaxed), 0b111111);
    }

    #[test]
    #[should_panic]
    fn merkle_hash_refuses_the_note_commitment_personalization() {
        merkle_hash(63, &[0; 32], &[0; 32]);
    }
}
