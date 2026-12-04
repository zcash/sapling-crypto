//! Implementation of the Pedersen hash function used in Sapling.

#[cfg(test)]
pub(crate) mod test_vectors;

pub(crate) mod windowed;

#[cfg(test)]
pub(crate) mod reference;

use alloc::vec::Vec;

#[derive(Copy, Clone)]
pub enum Personalization {
    NoteCommitment,
    MerkleTree(usize),
}

impl Personalization {
    /// Number of personalization bits prepended to every Pedersen hash input.
    pub(crate) const BITS: usize = 6;

    /// Exclusive upper bound on Merkle tree depths. The all-ones value is reserved for
    /// [`Personalization::NoteCommitment`].
    pub(crate) const MERKLE_DEPTH_LIMIT: usize = (1 << Self::BITS) - 1;

    pub fn get_bits(&self) -> Vec<bool> {
        match *self {
            Personalization::NoteCommitment => vec![true; Self::BITS],
            Personalization::MerkleTree(num) => {
                assert!(num < Self::MERKLE_DEPTH_LIMIT);

                (0..Self::BITS).map(|i| (num >> i) & 1 == 1).collect()
            }
        }
    }
}

/// Computes the Sapling Pedersen hash using tables shared with Merkle hashing.
///
/// Tables are initialized per generator on first use. Note commitments initialize
/// about 4 MiB of tables; the maximum-length input initializes about 6 MiB.
/// Initialization can dominate hashing time in short-lived workloads.
/// Lookup indices depend on the input, so this function is not constant-time.
///
/// # Panics
///
/// Panics for Merkle personalizations of 63 or greater, or if `bits` contains more
/// than 1128 bits (six generators, including the six personalization bits).
pub fn pedersen_hash<I>(personalization: Personalization, bits: I) -> jubjub::SubgroupPoint
where
    I: IntoIterator<Item = bool>,
{
    windowed::hash(personalization, bits)
}

#[cfg(test)]
pub mod test {
    use alloc::string::ToString;
    use group::Curve;

    use super::*;

    /// Note commitment message: 64-bit value, then the 256-bit encodings of g_d and pk_d.
    const NOTE_COMMITMENT_MESSAGE_BITS: usize = 64 + 256 + 256;

    pub struct TestVector<'a> {
        pub personalization: Personalization,
        pub input_bits: Vec<u8>,
        pub hash_u: &'a str,
        pub hash_v: &'a str,
    }

    #[test]
    fn test_pedersen_hash_points() {
        let test_vectors = test_vectors::get_vectors();

        assert!(!test_vectors.is_empty());

        for v in test_vectors.iter() {
            let input_bools: Vec<bool> = v.input_bits.iter().map(|&i| i == 1).collect();

            // The 6 bits prefix is handled separately
            assert_eq!(v.personalization.get_bits(), &input_bools[..6]);

            let expected = jubjub::ExtendedPoint::from(reference::pedersen_hash(
                v.personalization,
                input_bools[6..].iter().copied(),
            ))
            .to_affine();
            let p = jubjub::ExtendedPoint::from(pedersen_hash(
                v.personalization,
                input_bools.into_iter().skip(6),
            ))
            .to_affine();

            assert_eq!(p.get_u().to_string(), v.hash_u);
            assert_eq!(p.get_v().to_string(), v.hash_v);
            assert_eq!(p, expected);
        }
    }

    #[test]
    fn matches_scalar_reference_at_every_input_length() {
        use rand_core::{Rng, SeedableRng};
        use rand_xorshift::XorShiftRng;

        use super::windowed::{CHILD_BITS, MAX_MESSAGE_BITS, SEGMENT_BITS, WINDOW_BITS};

        let mut rng = XorShiftRng::from_seed([23; 16]);
        let bits: Vec<_> = (0..MAX_MESSAGE_BITS)
            .map(|_| rng.next_u32() & 1 != 0)
            .collect();
        // Message lengths where a window, a generator segment or a real input ends. Each
        // boundary is measured after the personalization bits, which share the first window.
        let generators = crate::constants::PEDERSEN_HASH_GENERATORS.len();
        let boundaries = [
            WINDOW_BITS - Personalization::BITS,
            2 * WINDOW_BITS - Personalization::BITS,
            2 * CHILD_BITS,
            NOTE_COMMITMENT_MESSAGE_BITS,
        ]
        .into_iter()
        .chain((1..=generators).map(|g| g * SEGMENT_BITS - Personalization::BITS));
        let lengths: Vec<usize> = [0, 1, 2]
            .into_iter()
            .chain(boundaries.flat_map(|b| [b - 1, b, b + 1]))
            .filter(|&len| len <= MAX_MESSAGE_BITS)
            .collect();
        let last_depth = Personalization::MERKLE_DEPTH_LIMIT - 1;
        for personalization in [
            Personalization::NoteCommitment,
            Personalization::MerkleTree(0),
            Personalization::MerkleTree(last_depth / 2),
            Personalization::MerkleTree(last_depth),
        ] {
            for len in 0..=bits.len() {
                assert_eq!(
                    pedersen_hash(personalization, bits[..len].iter().copied()),
                    reference::pedersen_hash(personalization, bits[..len].iter().copied()),
                    "{len} input bits"
                );
            }
            for &len in &lengths {
                for bit in [false, true] {
                    assert_eq!(
                        pedersen_hash(personalization, core::iter::repeat_n(bit, len)),
                        reference::pedersen_hash(personalization, core::iter::repeat_n(bit, len)),
                        "{len} copies of {bit}"
                    );
                }
            }
        }
    }

    #[test]
    fn consumes_non_send_unknown_length_input_once() {
        use alloc::rc::Rc;
        use core::cell::Cell;

        let reads = Rc::new(Cell::new(0));
        let mut source = [true; NOTE_COMMITMENT_MESSAGE_BITS].into_iter();
        let bits = core::iter::from_fn(|| source.next()).inspect(|_| {
            reads.set(reads.get() + 1);
        });
        assert_eq!(bits.size_hint(), (0, None));
        assert_eq!(
            pedersen_hash(Personalization::NoteCommitment, bits),
            reference::pedersen_hash(
                Personalization::NoteCommitment,
                [true; NOTE_COMMITMENT_MESSAGE_BITS]
            )
        );
        assert_eq!(reads.get(), NOTE_COMMITMENT_MESSAGE_BITS);
    }

    #[test]
    #[should_panic(expected = "we don't have enough generators")]
    fn rejects_input_beyond_generator_capacity() {
        pedersen_hash(
            Personalization::NoteCommitment,
            [false; windowed::MAX_MESSAGE_BITS + 1],
        );
    }
}
