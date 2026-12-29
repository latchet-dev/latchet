//! Sorting for short lists on paths where code size matters more than speed.
//!
//! The standard library compiles a full copy of its sort, several kilobytes,
//! for every element type and comparison. The lists sorted here come from
//! configuration and network maps, never from the packet path, so they all
//! share one copy: it sorts indexes, and only the final reordering is compiled
//! per type.

use std::cmp::Ordering;

/// Sorts in ascending order; equal elements keep their order.
pub fn sort<T: Ord>(items: &mut [T]) {
    sort_by(items, T::cmp);
}

/// Sorts with a comparison; equal elements keep their order.
pub fn sort_by<T>(items: &mut [T], mut compare: impl FnMut(&T, &T) -> Ordering) {
    if items.len() < 2 {
        return;
    }
    let mut order = sorted_order(items.len(), &mut |a, b| compare(&items[a], &items[b]));
    // Position `at` must receive the element at `order[at]`. Following each
    // cycle of that mapping moves every element once.
    for start in 0..order.len() {
        let mut at = start;
        loop {
            let from = std::mem::replace(&mut order[at], at);
            if from == start {
                break;
            }
            items.swap(at, from);
            at = from;
        }
    }
}

/// The indexes `0..len` in sorted order.
fn sorted_order(len: usize, compare: &mut dyn FnMut(usize, usize) -> Ordering) -> Vec<usize> {
    let mut order: Vec<usize> = (0..len).collect();
    // Comparing the index last makes the order total, which keeps the sort
    // stable without the larger stable implementation.
    order.sort_unstable_by(|&a, &b| compare(a, b).then(a.cmp(&b)));
    order
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_the_standard_stable_sort() {
        // A small multiplicative generator: repeatable, with many equal keys.
        let mut seed = 7u32;
        for len in 0..200usize {
            let items: Vec<(u32, usize)> = (0..len)
                .map(|index| {
                    seed = seed.wrapping_mul(1_103_515_245).wrapping_add(12_345);
                    ((seed >> 16) % 40, index)
                })
                .collect();
            let mut expected = items.clone();
            expected.sort_by_key(|item| item.0);
            let mut sorted = items.clone();
            sort_by(&mut sorted, |a, b| a.0.cmp(&b.0));
            assert_eq!(sorted, expected);

            let mut reversed = items;
            sort_by(&mut reversed, |a, b| b.cmp(a));
            expected.sort_by(|a, b| b.cmp(a));
            assert_eq!(reversed, expected);
            sort(&mut reversed);
            expected.sort();
            assert_eq!(reversed, expected);
        }
    }
}
