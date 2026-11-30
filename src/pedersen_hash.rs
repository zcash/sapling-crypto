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
    pub fn get_bits(&self) -> Vec<bool> {
        match *self {
            Personalization::NoteCommitment => vec![true, true, true, true, true, true],
            Personalization::MerkleTree(num) => {
                assert!(num < 63);

                (0..6).map(|i| (num >> i) & 1 == 1).collect()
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

        let mut rng = XorShiftRng::from_seed([23; 16]);
        let bits: Vec<_> = (0..1128).map(|_| rng.next_u32() & 1 != 0).collect();
        for personalization in [
            Personalization::NoteCommitment,
            Personalization::MerkleTree(0),
            Personalization::MerkleTree(31),
            Personalization::MerkleTree(62),
        ] {
            for len in 0..=bits.len() {
                assert_eq!(
                    pedersen_hash(personalization, bits[..len].iter().copied()),
                    reference::pedersen_hash(personalization, bits[..len].iter().copied()),
                    "{len} input bits"
                );
            }
            for len in [
                0, 1, 2, 3, 8, 9, 10, 182, 183, 184, 371, 372, 373, 509, 510, 511, 560, 561, 562,
                575, 576, 577, 1126, 1127, 1128,
            ] {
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
        let mut source = [true; 576].into_iter();
        let bits = core::iter::from_fn(|| source.next()).inspect(|_| {
            reads.set(reads.get() + 1);
        });
        assert_eq!(bits.size_hint(), (0, None));
        assert_eq!(
            pedersen_hash(Personalization::NoteCommitment, bits),
            reference::pedersen_hash(Personalization::NoteCommitment, [true; 576])
        );
        assert_eq!(reads.get(), 576);
    }

    #[test]
    #[should_panic(expected = "we don't have enough generators")]
    fn rejects_input_beyond_generator_capacity() {
        pedersen_hash(Personalization::NoteCommitment, [false; 1129]);
    }
}
