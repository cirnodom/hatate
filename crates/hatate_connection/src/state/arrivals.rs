//! Which client-initiated bidirectional streams can still reach accept_request.
use crate::quic::StreamId;
use alloc::collections::BTreeMap;

/// The ordinals below `next` and the disjoint inclusive ranges strictly
/// above it have all been passed to the application, or retired as non-requests.
/// A gap below an observed ordinal is already open in QUIC (RFC 9000 §2.1),
/// even when its stream header has not arrived.
#[derive(Default)]
pub(super) struct Arrivals {
    next: u64,
    opened: u64,
    runs: BTreeMap<u64, u64>,
}

fn ordinal(stream: StreamId) -> u64 {
    let raw = stream.get().get();
    debug_assert!(raw.is_multiple_of(4));
    raw / 4
}

impl Arrivals {
    pub(super) fn opened(&mut self, stream: StreamId) {
        self.opened = self.opened.max(ordinal(stream) + 1);
    }

    pub(super) fn retire(&mut self, stream: StreamId) {
        let n = ordinal(stream);
        self.opened = self.opened.max(n + 1);
        if n < self.next {
            return;
        }
        if n == self.next {
            self.next = self.runs.remove(&(n + 1)).map_or(n + 1, |end| end + 1);
            return;
        }
        let mut first = n;
        if let Some((&start, &end)) = self.runs.range(..=n).next_back() {
            if end >= n {
                return;
            }
            if end + 1 == n {
                first = start
            }
        }
        let last = self.runs.remove(&(n + 1)).unwrap_or(n);
        self.runs.insert(first, last);
    }

    pub(super) fn may_arrive(&self, stream: StreamId) -> bool {
        let n = ordinal(stream);
        n >= self.next
            && self
                .runs
                .range(..=n)
                .next_back()
                .is_none_or(|(_, end)| *end < n)
    }

    pub(super) fn pending(&self, stream: StreamId) -> bool {
        ordinal(stream) < self.opened && self.may_arrive(stream)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sakuya_var_int::VarInt;

    fn id(n: u64) -> StreamId {
        StreamId::new(VarInt::new(n * 4).unwrap())
    }

    #[test]
    fn later_headers_neither_remove_nor_reopen_a_gap() {
        fn check(order: &mut [u64], start: usize) {
            if start != order.len() {
                for j in start..order.len() {
                    order.swap(j, start);
                    check(order, start + 1);
                    order.swap(j, start);
                }
                return;
            }
            let mut progress = Arrivals::default();
            progress.opened(id(order.len() as u64 - 1));
            assert!(progress.pending(id(0)));
            for (i, &number) in order.iter().enumerate() {
                progress.retire(id(number));
                progress.retire(id(number));
                for (j, &other) in order.iter().enumerate() {
                    assert_eq!(progress.may_arrive(id(other)), j > i);
                    assert_eq!(progress.pending(id(other)), j > i);
                }
                let remaining = order.len() - (i + 1);
                assert!(progress.runs.len() <= remaining);
                assert!(progress.may_arrive(id(order.len() as u64)));
                assert!(!progress.pending(id(order.len() as u64)));
            }
            assert!(progress.runs.is_empty());
            assert_eq!(progress.next, order.len() as u64);
        }
        check(&mut [0, 1, 2, 3, 4, 5], 0)
    }

    #[test]
    fn an_observed_high_ordinal_does_not_allocate_for_every_possible_gap() {
        let mut p = Arrivals::default();
        let last = (1u64 << 60) - 1;
        p.opened(id(last));
        assert!(p.runs.is_empty());
        p.retire(id(last));
        p.retire(id(last - 2));
        assert!(p.pending(id(0)));
        assert!(p.pending(id(last - 1)));
        assert_eq!(p.runs.len(), 2);
        p.retire(id(last - 1));
        assert!(!p.pending(id(last - 1)));
        assert_eq!(p.runs.len(), 1);
    }
}
