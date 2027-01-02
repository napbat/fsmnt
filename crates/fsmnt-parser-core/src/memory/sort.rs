//! Sorting with a small stack.

use core::cmp::Ordering;

/// Sorts `values` without a buffer. Equal values can change their order.
///
/// `sort_unstable` of the standard library has a buffer of up to 4 KiB on the
/// stack for values of more than a few bytes. That is a third of the smallest
/// stack of a driver. This function is slower for a long slice that is not
/// sorted yet.
pub fn sort_by<T>(values: &mut [T], mut compare: impl FnMut(&T, &T) -> Ordering) {
    if values.is_sorted_by(|left, right| compare(left, right).is_le()) {
        return;
    }
    // A heapsort: the largest value of the heap goes to its end.
    for root in (0..values.len() / 2).rev() {
        sift_down(values, root, &mut compare);
    }
    for end in (1..values.len()).rev() {
        values.swap(0, end);
        sift_down(&mut values[..end], 0, &mut compare);
    }
}

/// Sorts `values` by a key, as [`sort_by`] does.
pub fn sort_by_key<T, K: Ord>(values: &mut [T], mut key: impl FnMut(&T) -> K) {
    sort_by(values, |left, right| key(left).cmp(&key(right)));
}

fn sift_down<T>(heap: &mut [T], mut root: usize, compare: &mut impl FnMut(&T, &T) -> Ordering) {
    loop {
        let mut child = 2 * root + 1;
        if child >= heap.len() {
            return;
        }
        if child + 1 < heap.len() && compare(&heap[child], &heap[child + 1]).is_lt() {
            child += 1;
        }
        if compare(&heap[root], &heap[child]).is_ge() {
            return;
        }
        heap.swap(root, child);
        root = child;
    }
}

#[cfg(test)]
mod tests {
    use std::vec::Vec;

    use super::*;

    #[test]
    fn each_length_and_order_is_sorted() {
        for length in 0..200_u32 {
            for factor in [0, 1, 7, 199] {
                let mut values: Vec<_> = (0..length).map(|index| index * factor % 101).collect();
                let mut expected = values.clone();
                expected.sort_unstable();
                sort_by(&mut values, Ord::cmp);
                assert_eq!(values, expected);
                sort_by_key(&mut values, |value| core::cmp::Reverse(*value));
                expected.reverse();
                assert_eq!(values, expected);
            }
        }
    }
}
