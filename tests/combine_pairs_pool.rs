use incrementalmerkletree::{frontier::Frontier, Hashable, Level};
use sapling_crypto::Node;

// This integration test runs in its own process, before any other test can initialize rayon.
#[test]
fn serial_batches_leave_the_global_pool_uninitialized() {
    let node = Node::empty_leaf();
    let level = Level::from(0);
    let pairs = vec![(&node, &node); 1000];
    let widths: &[usize] = if cfg!(feature = "multicore") {
        &[0, 1, 33, 63]
    } else {
        &[0, 1, 33, 63, 64, 65, 1000]
    };
    for &width in widths {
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

    let mut frontier = Frontier::<Node, 32>::empty();
    let leaves = if cfg!(feature = "multicore") { 4 } else { 2048 };
    assert!(frontier.append_batch(&vec![node; leaves]));

    rayon::ThreadPoolBuilder::new()
        .num_threads(2)
        .build_global()
        .expect("serial batches must not initialize the global rayon pool");
}
