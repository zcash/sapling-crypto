//! Scalar-accumulating reference implementation for differential tests.

use alloc::vec::Vec;
use core::ops::{AddAssign, Neg};
use ff::PrimeField;
use group::Group;

use super::Personalization;
use crate::constants::{PEDERSEN_HASH_CHUNKS_PER_GENERATOR, PEDERSEN_HASH_EXP_WINDOW_SIZE};

// Local on purpose: this oracle shares no constants or helpers with the windowed code.

/// The spec weights chunk `j` of a segment by `2^(4(j-1))`: four doublings per chunk.
const CHUNK_STEP_DOUBLINGS: usize = 4;

/// Bits per `u64` limb of the scalar's little-endian encoding
const LIMB_BITS: usize = u64::BITS as usize;

/// Bytes per `u64` limb
const LIMB_BYTES: usize = core::mem::size_of::<u64>();

pub(crate) fn pedersen_hash<I>(personalization: Personalization, bits: I) -> jubjub::SubgroupPoint
where
    I: IntoIterator<Item = bool>,
{
    let mut bits = personalization.get_bits().into_iter().chain(bits);
    let mut result = jubjub::SubgroupPoint::identity();
    let mut generators = crate::constants::PEDERSEN_HASH_EXP_TABLE.iter();

    loop {
        let mut acc = jubjub::Fr::zero();
        let mut cur = jubjub::Fr::one();
        let mut chunks_remaining = PEDERSEN_HASH_CHUNKS_PER_GENERATOR;
        let mut encountered_bits = false;

        while let Some(a) = bits.next() {
            encountered_bits = true;
            let b = bits.next().unwrap_or(false);
            let c = bits.next().unwrap_or(false);
            let mut tmp = cur;
            if a {
                tmp.add_assign(&cur);
            }
            // One of the chunk's doublings: bit `b` has twice the weight of bit `a`.
            cur = cur.double();
            if b {
                tmp.add_assign(&cur);
            }
            if c {
                tmp = tmp.neg();
            }
            acc.add_assign(&tmp);
            chunks_remaining -= 1;
            if chunks_remaining == 0 {
                break;
            } else {
                // The remaining doublings to the next chunk's weight
                for _ in 1..CHUNK_STEP_DOUBLINGS {
                    cur = cur.double();
                }
            }
        }
        if !encountered_bits {
            break;
        }

        let mut table: &[Vec<jubjub::SubgroupPoint>] =
            generators.next().expect("we don't have enough generators");
        let window = PEDERSEN_HASH_EXP_WINDOW_SIZE as usize;
        let window_mask = (1u64 << window) - 1;
        let acc = acc.to_repr();
        let num_limbs: usize = acc.as_ref().len() / LIMB_BYTES;
        // One zero limb past the end, for the last window when it crosses the top limb
        let mut limbs = vec![0u64; num_limbs + 1];
        for (src, dst) in acc
            .chunks_exact(LIMB_BYTES)
            .zip(limbs[..num_limbs].iter_mut())
        {
            *dst = u64::from_le_bytes(src.try_into().expect("correct length"));
        }
        let mut tmp = jubjub::SubgroupPoint::identity();
        let mut pos = 0;
        while pos < jubjub::Fr::NUM_BITS as usize {
            let u64_idx = pos / LIMB_BITS;
            let bit_idx = pos % LIMB_BITS;
            let i = (if bit_idx + window < LIMB_BITS {
                limbs[u64_idx] >> bit_idx
            } else {
                (limbs[u64_idx] >> bit_idx) | (limbs[u64_idx + 1] << (LIMB_BITS - bit_idx))
            } & window_mask) as usize;
            tmp += table[0][i];
            pos += window;
            table = &table[1..];
        }
        result += tmp;
    }
    result
}
