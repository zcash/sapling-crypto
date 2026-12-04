use incrementalmerkletree::{frontier::Frontier, Hashable, Level};
use sapling_crypto::{Node, NOTE_COMMITMENT_TREE_DEPTH};

/// The width below which `combine_pairs` stays on the calling thread. It is private in
/// the crate; a compile-time check there names this file, so the two move together.
const MIN_PARALLEL_PAIRS: usize = 64;

/// A batch well above the threshold
const WIDE_BATCH: usize = 1000;

// This integration test runs in its own process, before any other test can initialize rayon.
#[test]
fn serial_batches_leave_the_global_pool_uninitialized() {
    let node = Node::empty_leaf();
    let level = Level::from(0);
    let pairs = vec![(&node, &node); WIDE_BATCH];
    let serial = [0, 1, MIN_PARALLEL_PAIRS / 2 + 1, MIN_PARALLEL_PAIRS - 1];
    let parallel = [MIN_PARALLEL_PAIRS, MIN_PARALLEL_PAIRS + 1, WIDE_BATCH];
    // Without `multicore`, batches of every width are serial
    let widths: Vec<usize> = if cfg!(feature = "multicore") {
        serial.to_vec()
    } else {
        serial.into_iter().chain(parallel).collect()
    };
    for &width in &widths {
        let expected = vec![Node::combine(level, &node, &node); width];
        assert_eq!(
            Node::combine_pairs(level, pairs[..width].iter().copied()),
            expected
        );
        assert_eq!(
            Node::combine_pairs(
                level,
                pairs
                    .iter()
                    .enumerate()
                    .filter(|(i, _)| *i < width)
                    .map(|(_, pair)| *pair),
            ),
            expected
        );
        let mut input = pairs[..width].iter().copied();
        assert_eq!(
            Node::combine_pairs(level, core::iter::from_fn(|| input.next())),
            expected
        );
    }

    let mut frontier = Frontier::<Node, NOTE_COMMITMENT_TREE_DEPTH>::empty();
    // Level 0 sees half as many pairs as leaves, and each level above halves it again.
    // With `multicore`, stay below the threshold at every level; without it, go well above.
    let leaves = if cfg!(feature = "multicore") {
        2 * (MIN_PARALLEL_PAIRS - 1)
    } else {
        32 * MIN_PARALLEL_PAIRS
    };
    assert!(frontier.append_batch(&vec![node; leaves]));

    rayon::ThreadPoolBuilder::new()
        .num_threads(2)
        .build_global()
        .expect("serial batches must not initialize the global rayon pool");
}
