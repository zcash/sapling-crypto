use group::{ff::PrimeField, Curve};
use incrementalmerkletree::{Hashable, Level};
use lazy_static::lazy_static;
use subtle::CtOption;

use alloc::vec::Vec;
use core::fmt;

use super::{note::ExtractedNoteCommitment, pedersen_hash::windowed};

#[cfg(feature = "multicore")]
use rayon::prelude::*;

pub const NOTE_COMMITMENT_TREE_DEPTH: u8 = 32;
pub type CommitmentTree =
    incrementalmerkletree::frontier::CommitmentTree<Node, NOTE_COMMITMENT_TREE_DEPTH>;
pub type IncrementalWitness =
    incrementalmerkletree::witness::IncrementalWitness<Node, NOTE_COMMITMENT_TREE_DEPTH>;
pub type MerklePath = incrementalmerkletree::MerklePath<Node, NOTE_COMMITMENT_TREE_DEPTH>;

lazy_static! {
    static ref UNCOMMITTED_SAPLING: bls12_381::Scalar = bls12_381::Scalar::one();
    static ref EMPTY_ROOTS: Vec<Node> = empty_roots();
}

fn empty_roots() -> Vec<Node> {
    let mut v = vec![Node::empty_leaf()];
    for d in 0..NOTE_COMMITMENT_TREE_DEPTH {
        let next = Node::combine(d.into(), &v[usize::from(d)], &v[usize::from(d)]);
        v.push(next);
    }
    v
}

/// Compute a parent node in the Sapling commitment tree given its two children.
pub fn merkle_hash(depth: usize, lhs: &[u8; 32], rhs: &[u8; 32]) -> [u8; 32] {
    windowed::merkle_hash_projective(depth, lhs, rhs)
        .to_affine()
        .get_u()
        .to_repr()
}

/// The root of a Sapling commitment tree.
#[derive(Eq, PartialEq, Clone, Copy, Debug)]
pub struct Anchor(jubjub::Base);

impl From<jubjub::Base> for Anchor {
    fn from(anchor_field: jubjub::Base) -> Anchor {
        Anchor(anchor_field)
    }
}

impl From<Node> for Anchor {
    fn from(anchor: Node) -> Anchor {
        Anchor(anchor.0)
    }
}

impl Anchor {
    /// The anchor of the empty Sapling note commitment tree.
    ///
    /// This anchor does not correspond to any valid anchor for a spend, so it
    /// may only be used for coinbase bundles or in circumstances where Sapling
    /// functionality is not active.
    pub fn empty_tree() -> Anchor {
        Anchor(Node::empty_root(NOTE_COMMITMENT_TREE_DEPTH.into()).0)
    }

    pub(crate) fn inner(&self) -> jubjub::Base {
        self.0
    }

    /// Parses a Sapling anchor from a byte encoding.
    pub fn from_bytes(bytes: [u8; 32]) -> CtOption<Anchor> {
        jubjub::Base::from_repr(bytes).map(Self)
    }

    /// Returns the byte encoding of this anchor.
    pub fn to_bytes(self) -> [u8; 32] {
        self.0.to_repr()
    }
}

/// A node within the Sapling commitment tree.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Node(jubjub::Base);

impl fmt::Debug for Node {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Node")
            .field("repr", &hex::encode(self.0.to_bytes()))
            .finish()
    }
}

impl Node {
    /// Creates a tree leaf from the given Sapling note commitment.
    pub fn from_cmu(value: &ExtractedNoteCommitment) -> Self {
        Node(value.inner())
    }

    /// Constructs a new note commitment tree node from a [`bls12_381::Scalar`]
    pub fn from_scalar(cmu: bls12_381::Scalar) -> Self {
        Self(cmu)
    }

    /// Parses a tree leaf from the bytes of a Sapling note commitment.
    ///
    /// Returns `None` if the provided bytes represent a non-canonical encoding.
    pub fn from_bytes(bytes: [u8; 32]) -> CtOption<Self> {
        jubjub::Base::from_repr(bytes).map(Self)
    }

    /// Returns the canonical byte representation of this node.
    pub fn to_bytes(&self) -> [u8; 32] {
        self.0.to_repr()
    }

    /// Returns the wrapped value
    #[cfg(feature = "circuit")]
    pub(crate) fn inner(&self) -> &jubjub::Base {
        &self.0
    }

    /// Hashes same-level node pairs together, sharing one inversion across the batch.
    ///
    /// Every pair is evaluated at `level`. As with [`Hashable::combine`], the caller is
    /// responsible for supplying children that belong at that level, and each digest equals
    /// [`Hashable::combine`]'s.
    ///
    /// Consumes the input iterator once and returns one digest per pair, preserving order.
    /// An empty iterator returns an empty vector.
    ///
    /// This always runs on the calling thread, whatever the batch size and features. It is
    /// the batched alternative to [`Hashable::combine_pairs`] for callers that must not
    /// touch rayon, which `combine_pairs` does for wide batches when `multicore` is
    /// enabled.
    ///
    /// # Panics
    ///
    /// Panics if `pairs` is not empty and `level` is 63 or greater.
    #[must_use]
    pub fn combine_batch<'a, I>(level: Level, pairs: I) -> Vec<Self>
    where
        I: IntoIterator<Item = (&'a Self, &'a Self)>,
    {
        let mut pairs = pairs.into_iter().peekable();
        let Some((lhs, rhs)) = pairs.next() else {
            return Vec::new();
        };
        if pairs.peek().is_none() {
            return vec![Self::combine(level, lhs, rhs)];
        }

        let mut hashes: Vec<jubjub::ExtendedPoint> = core::iter::once((lhs, rhs))
            .chain(pairs)
            .map(|(lhs, rhs)| {
                windowed::merkle_hash_projective(level.into(), &lhs.0.to_bytes(), &rhs.0.to_bytes())
            })
            .collect();
        jubjub::batch_normalize(&mut hashes)
            .map(|hash| Node(hash.get_u()))
            .collect()
    }
}

impl Hashable for Node {
    fn empty_leaf() -> Self {
        Node(*UNCOMMITTED_SAPLING)
    }

    fn combine(level: Level, lhs: &Self, rhs: &Self) -> Self {
        let hash =
            windowed::merkle_hash_projective(level.into(), &lhs.0.to_bytes(), &rhs.0.to_bytes());
        Node(hash.to_affine().get_u())
    }

    /// Hashes pairs with [`Node::combine_batch`].
    ///
    /// Callers rarely invoke this directly. The batch methods of
    /// [`incrementalmerkletree::frontier`] (for example `Frontier::append_batch` and
    /// `Frontier::append_batch_visiting`) call it once per tree level, so everything below
    /// also applies to them.
    ///
    /// # Threading (`multicore` feature, enabled by default)
    ///
    /// - A batch with fewer than 64 pairs is hashed on the calling thread and never touches
    ///   rayon.
    /// - A batch with 64 or more pairs is split into chunks and hashed on the *current*
    ///   rayon pool: the pool of the worker thread that calls this, or else the global
    ///   pool.
    /// - If the caller is not on a rayon worker thread and the global pool does not exist
    ///   yet, this call creates it, with rayon's default configuration (one thread per
    ///   logical CPU unless `RAYON_NUM_THREADS` says otherwise). The pool then lives for
    ///   the rest of the process, and a later `ThreadPoolBuilder::build_global` fails.
    ///
    /// To control which threads do the hashing:
    ///
    /// - Run the call inside `rayon::ThreadPool::install` to use a specific pool.
    /// - Call `rayon::ThreadPoolBuilder::build_global` before the first wide batch to
    ///   configure the global pool.
    /// - Disable the `multicore` feature to hash every batch on the calling thread.
    ///
    /// Without `multicore`, every batch is hashed on the calling thread and rayon is not
    /// linked.
    ///
    /// # Deadlock hazard
    ///
    /// With `multicore`, a caller running on a rayon worker thread must not hold a lock
    /// (for example a `Mutex` guarding a database connection or a wallet) while it calls
    /// this function or a frontier batch method, if any other task in the same pool may
    /// try to take that lock. The sequence that deadlocks:
    ///
    /// 1. Task A, on a worker of pool P, takes lock L and starts a wide batch.
    /// 2. While waiting for the chunks to finish, the worker does not block: rayon makes it
    ///    run other queued tasks of P, which can include task B.
    /// 3. Task B tries to take L, which A holds. B blocks the worker, so A never resumes
    ///    and never releases L.
    ///
    /// Switching to another pool with `ThreadPool::install` does not remove this hazard:
    /// while waiting for that pool, the calling worker can still run queued tasks from its
    /// original pool that try to take the lock.
    ///
    /// To avoid it, release the lock before the batch call, call from a thread that is not
    /// a rayon worker, or call [`Node::combine_batch`] directly without wrapping it in
    /// `ThreadPool::install`. Callers that are not on a rayon worker thread are not affected.
    ///
    /// # Panics
    ///
    /// - Panics if `pairs` is not empty and `level` is 63 or greater.
    /// - With `multicore`, panics if a wide batch initializes the global rayon
    ///   pool and rayon cannot build it, for example because the process cannot start threads.
    fn combine_pairs<'a, I>(level: Level, pairs: I) -> Vec<Self>
    where
        Self: 'a,
        I: IntoIterator<Item = (&'a Self, &'a Self)>,
    {
        #[cfg(feature = "multicore")]
        {
            let pairs = pairs.into_iter();
            if pairs
                .size_hint()
                .1
                .is_some_and(|len| len < MIN_PARALLEL_PAIRS)
            {
                return Self::combine_batch(level, pairs);
            }
            let pairs: Vec<_> = pairs.collect();
            if pairs.len() < MIN_PARALLEL_PAIRS {
                return Self::combine_batch(level, pairs);
            }
            let threads = rayon::current_num_threads();
            if threads == 1 {
                return Self::combine_batch(level, pairs);
            }
            let per_task = pairs
                .len()
                .div_ceil(threads)
                .clamp(MIN_PAIRS_PER_TASK, MAX_PAIRS_PER_TASK);
            pairs
                .par_chunks(per_task)
                .flat_map_iter(|pairs| Self::combine_batch(level, pairs.iter().copied()))
                .collect()
        }
        #[cfg(not(feature = "multicore"))]
        {
            Self::combine_batch(level, pairs)
        }
    }

    fn empty_root(level: Level) -> Self {
        EMPTY_ROOTS[<usize>::from(level)]
    }
}

/// Minimum target chunk size; the final chunk can contain fewer pairs.
#[cfg_attr(not(feature = "multicore"), allow(dead_code))]
const MIN_PAIRS_PER_TASK: usize = 32;

/// Most pairs per rayon task (more tasks than threads: balance across P- and E-cores)
#[cfg_attr(not(feature = "multicore"), allow(dead_code))]
const MAX_PAIRS_PER_TASK: usize = 256;

/// Batches with fewer pairs are hashed on the calling thread (two minimum-size tasks).
#[cfg_attr(not(feature = "multicore"), allow(dead_code))]
const MIN_PARALLEL_PAIRS: usize = 2 * MIN_PAIRS_PER_TASK;

// The threshold is written out in the `combine_pairs` docs, CHANGELOG.md and
// tests/combine_pairs_pool.rs; update them together with this value.
const _: () = assert!(MIN_PARALLEL_PAIRS == 64, "update the documented threshold");

impl From<Node> for bls12_381::Scalar {
    fn from(node: Node) -> Self {
        node.0
    }
}

#[cfg(any(test, feature = "test-dependencies"))]
pub(super) mod testing {
    use ff::Field;
    use proptest::prelude::*;
    use rand::{
        distr::{Distribution, StandardUniform},
        Rng,
    };

    use super::{Anchor, Node};
    use crate::note::testing::arb_cmu;

    prop_compose! {
        pub fn arb_node()(cmu in arb_cmu()) -> Node {
            Node::from_cmu(&cmu)
        }
    }

    prop_compose! {
        /// An anchor that is not the root of any known tree.
        pub fn arb_anchor()(root in arb_node()) -> Anchor {
            Anchor::from(root)
        }
    }

    impl Node {
        /// Return a random fake `MerkleHashOrchard`.
        pub fn random(rng: &mut impl Rng) -> Self {
            StandardUniform.sample(rng)
        }
    }

    impl Distribution<Node> for StandardUniform {
        fn sample<R: Rng + ?Sized>(&self, rng: &mut R) -> Node {
            Node::from_scalar(bls12_381::Scalar::random(rng))
        }
    }
}

#[cfg(test)]
mod tests {
    use alloc::{rc::Rc, vec::Vec};
    use core::{cell::Cell, convert::Infallible};
    use group::Curve;
    use incrementalmerkletree::{
        frontier::Frontier, testing::check_combine_pairs, Hashable, Level,
    };
    use rand_core::SeedableRng;
    use rand_xorshift::XorShiftRng;

    use super::{
        merkle_hash, Anchor, Node, MAX_PAIRS_PER_TASK, MIN_PAIRS_PER_TASK, MIN_PARALLEL_PAIRS,
        NOTE_COMMITMENT_TREE_DEPTH,
    };
    use crate::pedersen_hash::{reference, Personalization};
    use group::ff::PrimeField;

    const BYTE_BITS: usize = u8::BITS as usize;

    /// Low bits of each child that the Merkle hash reads
    const CHILD_BITS: usize = bls12_381::Scalar::NUM_BITS as usize;

    /// A batch that spans several tasks of the largest size and is not a multiple of any
    /// task size
    const WIDE_BATCH: usize = 1000;
    const _: () = assert!(WIDE_BATCH > 2 * MAX_PAIRS_PER_TASK);

    /// First, middle and last Merkle depth
    fn sample_depths() -> [usize; 3] {
        let last = Personalization::MERKLE_DEPTH_LIMIT - 1;
        [0, last / 2, last]
    }

    /// Widths on either side of every task-size boundary of `combine_pairs`, up to `max`
    fn boundary_widths(max: usize) -> Vec<usize> {
        let boundaries = [
            MIN_PAIRS_PER_TASK,
            MIN_PARALLEL_PAIRS,
            MAX_PAIRS_PER_TASK,
            2 * MAX_PAIRS_PER_TASK,
        ];
        [0, 1, 2, 3]
            .into_iter()
            .chain(boundaries.into_iter().flat_map(|b| [b - 1, b, b + 1]))
            .chain([WIDE_BATCH])
            .filter(|&width| width <= max)
            .collect()
    }

    /// Flips the bit at index [`CHILD_BITS`], which the hash ignores
    fn flip_ignored_bit(child: &mut [u8; 32]) {
        child[CHILD_BITS / BYTE_BITS] ^= 1 << (CHILD_BITS % BYTE_BITS);
    }

    #[test]
    fn public_merkle_hash_matches_reference_for_arbitrary_child_bytes() {
        let mut high_bit = [0; 32];
        flip_ignored_bit(&mut high_bit);
        for depth in sample_depths() {
            for (mut lhs, mut rhs) in [
                ([0; 32], [0; 32]),
                ([0xff; 32], [0xff; 32]),
                (high_bit, [0; 32]),
                ([0; 32], high_bit),
                ([0x55; 32], [0xaa; 32]),
            ] {
                let bits = |child: [u8; 32]| {
                    (0..CHILD_BITS)
                        .map(move |bit| (child[bit / BYTE_BITS] >> (bit % BYTE_BITS)) & 1 != 0)
                };
                let expected = jubjub::ExtendedPoint::from(reference::pedersen_hash(
                    Personalization::MerkleTree(depth),
                    bits(lhs).chain(bits(rhs)),
                ))
                .to_affine()
                .get_u()
                .to_bytes();
                assert_eq!(merkle_hash(depth, &lhs, &rhs), expected);
                flip_ignored_bit(&mut lhs);
                assert_eq!(merkle_hash(depth, &lhs, &rhs), expected);
                flip_ignored_bit(&mut rhs);
                assert_eq!(merkle_hash(depth, &lhs, &rhs), expected);
            }
        }
    }

    #[test]
    fn combine_batch_matches_combine_at_every_level_and_width() {
        let rng = &mut XorShiftRng::from_seed([5; 16]);
        let pairs: Vec<(Node, Node)> = (0..=MIN_PARALLEL_PAIRS)
            .map(|_| (Node::random(rng), Node::random(rng)))
            .collect();

        for level in 0..NOTE_COMMITMENT_TREE_DEPTH {
            let level = Level::from(level);
            for width in boundary_widths(pairs.len()) {
                let expected: Vec<Node> = pairs[..width]
                    .iter()
                    .map(|(lhs, rhs)| Node::combine(level, lhs, rhs))
                    .collect();
                let actual =
                    Node::combine_batch(level, pairs[..width].iter().map(|(lhs, rhs)| (lhs, rhs)));
                assert_eq!(actual, expected, "level {level:?}, width {width}");
            }
        }
    }

    #[test]
    fn combine_pairs_equals_combine_per_pair_across_task_splits() {
        check_pair_batches();
    }

    fn check_pair_batches() {
        let rng = &mut XorShiftRng::from_seed([9; 16]);
        let pairs: Vec<_> = (0..WIDE_BATCH)
            .map(|_| (Node::random(rng), Node::random(rng)))
            .collect();

        for level in sample_depths().map(|depth| Level::from(depth as u8)) {
            for width in boundary_widths(pairs.len()) {
                check_combine_pairs(level, &pairs[..width]);
            }
        }
    }

    #[cfg(feature = "multicore")]
    #[test]
    fn combine_pairs_preserves_order_in_explicit_thread_pools() {
        for threads in [1, 2, 4] {
            rayon::ThreadPoolBuilder::new()
                .num_threads(threads)
                .build()
                .unwrap()
                .install(|| {
                    check_pair_batches();
                    check_non_send_iterators();
                });
        }
    }

    #[test]
    fn combine_pairs_consumes_non_send_iterators_once() {
        check_non_send_iterators();
    }

    fn check_non_send_iterators() {
        let rng = &mut XorShiftRng::from_seed([11; 16]);
        let pairs: Vec<_> = (0..WIDE_BATCH)
            .map(|_| (Node::random(rng), Node::random(rng)))
            .collect();
        let level = Level::from(15);
        // Empty, one pair, two serial batches (the largest one last), and a parallel one
        for width in [
            0,
            1,
            MIN_PAIRS_PER_TASK + 1,
            MIN_PARALLEL_PAIRS - 1,
            WIDE_BATCH,
        ] {
            let expected: Vec<_> = pairs[..width]
                .iter()
                .map(|(lhs, rhs)| Node::combine(level, lhs, rhs))
                .collect();
            for source in [&pairs[..width], &pairs[..]] {
                let reads = Rc::new(Cell::new(0));
                let input = source
                    .iter()
                    .enumerate()
                    .filter(|(i, _)| {
                        reads.set(reads.get() + 1);
                        *i < width
                    })
                    .map(|(_, (lhs, rhs))| (lhs, rhs));
                assert_eq!(Node::combine_pairs(level, input), expected);
                assert_eq!(reads.get(), source.len());
            }

            let reads = Rc::new(Cell::new(0));
            let mut source = pairs[..width].iter();
            let input = core::iter::from_fn(|| source.next()).map(|(lhs, rhs)| {
                reads.set(reads.get() + 1);
                (lhs, rhs)
            });
            assert_eq!(input.size_hint(), (0, None));
            assert_eq!(Node::combine_pairs(level, input), expected);
            assert_eq!(reads.get(), width);
        }
    }

    #[test]
    fn frontier_batch_appends_match_per_leaf_appends() {
        let rng = &mut XorShiftRng::from_seed([13; 16]);
        // Two leaves per pair at the bottom level, so probe twice the pair boundaries
        let starts: Vec<usize> = boundary_widths(MAX_PAIRS_PER_TASK + 1);
        let widths: Vec<usize> = boundary_widths(2 * MIN_PARALLEL_PAIRS + 1)
            .into_iter()
            .chain([2 * MAX_PAIRS_PER_TASK + 1])
            .collect();
        let total = starts.iter().max().unwrap() + widths.iter().sum::<usize>();
        let leaves: Vec<_> = (0..total).map(|_| Node::random(rng)).collect();
        for &start in &starts {
            let mut expected = Frontier::<Node, NOTE_COMMITMENT_TREE_DEPTH>::empty();
            for leaf in &leaves[..start] {
                assert!(expected.append(*leaf));
            }
            let mut batched = expected.clone();
            let mut visiting = expected.clone();
            let mut offset = start;
            for &width in &widths {
                let batch = &leaves[offset..offset + width];
                for leaf in batch {
                    assert!(expected.append(*leaf));
                }
                assert!(batched.append_batch(batch));
                assert_eq!(
                    visiting.append_batch_visiting(batch, |_, _| Ok::<(), Infallible>(())),
                    Ok(true)
                );
                assert_eq!(
                    batched, expected,
                    "start {start}, offset {offset}, width {width}"
                );
                assert_eq!(
                    visiting, expected,
                    "start {start}, offset {offset}, width {width}"
                );
                assert_eq!(batched.root(), expected.root());
                assert_eq!(visiting.root(), expected.root());
                offset += width;
            }
        }
    }

    #[test]
    fn frontier_rejects_oversized_batches_without_changing_the_root() {
        const DEPTH: u8 = 4;
        const CAPACITY: usize = 1 << DEPTH;
        let mut frontier = Frontier::<Node, DEPTH>::empty();
        assert!(frontier.append_batch(&[Node::empty_leaf(); CAPACITY - 1]));
        let before = frontier.clone();
        let root = frontier.root();
        // One leaf fits, two do not
        assert!(!frontier.append_batch(&[Node::empty_leaf(); 2]));
        assert_eq!(frontier, before);
        assert_eq!(frontier.root(), root);
        assert!(frontier.append_batch(&[Node::empty_leaf()]));
        assert_eq!(frontier.root(), Node::empty_root(Level::from(DEPTH)));
    }

    /// Published Sapling empty root (zcashd's `3e49b5f9…c2fb`, byte-reversed here)
    #[test]
    fn combine_rebuilds_the_published_empty_root() {
        let root = Anchor::from(Node::empty_root(NOTE_COMMITMENT_TREE_DEPTH.into()));
        assert_eq!(
            hex::encode(root.to_bytes()),
            "fbc2f4300c01f0b7820d00e3347c8da4ee614674376cbc45359daa54f9b5493e"
        );
    }
}
