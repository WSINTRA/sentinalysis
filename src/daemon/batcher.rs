//! Bounded in-memory buffers for the agent (Docker log lines, telemetry
//! events).
//!
//! When the hub is unreachable, items accumulate up to the configured max;
//! beyond that the OLDEST items are dropped (never blocks, never grows
//! unbounded) and counted so gaps are observable.

use std::collections::VecDeque;

/// A log line awaiting forwarding.
#[derive(Debug, Clone, PartialEq)]
pub struct PendingLine {
    pub timestamp_ms: i64,
    pub container: String,
    pub stream: String,
    pub message: String,
}

/// Bounded FIFO with drop-oldest overflow semantics.
#[derive(Debug)]
pub struct BoundedBatcher<T = PendingLine> {
    buf: VecDeque<T>,
    max: usize,
    dropped_since_report: u64,
    total_dropped: u64,
}

impl<T> BoundedBatcher<T> {
    #[must_use]
    pub fn new(max: usize) -> Self {
        Self {
            buf: VecDeque::new(),
            max: max.max(1),
            dropped_since_report: 0,
            total_dropped: 0,
        }
    }

    /// Pushes an item; drops the oldest when at capacity.
    pub fn push(&mut self, line: T) {
        while self.buf.len() >= self.max {
            if self.buf.pop_front().is_some() {
                self.dropped_since_report += 1;
                self.total_dropped += 1;
            }
        }
        self.buf.push_back(line);
    }

    /// Drains up to `n` items for a flush.
    pub fn drain(&mut self, n: usize) -> Vec<T> {
        let n = n.min(self.buf.len());
        self.buf.drain(..n).collect()
    }

    /// Takes at most `max_items` items whose `size_of` adds up to at most
    /// `max_bytes`; the first item is always taken.
    pub fn drain_within(
        &mut self,
        max_items: usize,
        max_bytes: usize,
        size_of: impl Fn(&T) -> usize,
    ) -> Vec<T> {
        if max_items == 0 {
            return Vec::new();
        }
        let mut bytes = 0;
        let n = self
            .buf
            .iter()
            .take(max_items)
            .take_while(|item| {
                bytes += size_of(item);
                bytes <= max_bytes
            })
            .count()
            .max(1);
        self.drain(n)
    }

    /// Puts a failed batch back at the front, ahead of newer items. Past
    /// capacity the oldest (front of the batch) are dropped and counted.
    pub fn requeue_front(&mut self, items: Vec<T>) {
        let room = self.max.saturating_sub(self.buf.len());
        let skip = items.len().saturating_sub(room);
        let dropped = u64::try_from(skip).unwrap_or(u64::MAX);
        self.dropped_since_report += dropped;
        self.total_dropped += dropped;
        for item in items.into_iter().skip(skip).rev() {
            self.buf.push_front(item);
        }
    }

    /// Current buffered count.
    #[must_use]
    pub fn len(&self) -> usize {
        self.buf.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    /// Takes the count of lines dropped since the last report.
    pub fn take_dropped(&mut self) -> u64 {
        std::mem::take(&mut self.dropped_since_report)
    }

    /// Cumulative drops (for shutdown reporting).
    #[must_use]
    pub fn total_dropped(&self) -> u64 {
        self.total_dropped
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn line(i: usize) -> PendingLine {
        PendingLine {
            timestamp_ms: i as i64,
            container: "app".into(),
            stream: "stdout".into(),
            message: format!("line {i}"),
        }
    }

    #[test]
    fn holds_under_capacity() {
        let mut batcher = BoundedBatcher::new(10);
        for i in 0..10 {
            batcher.push(line(i));
        }
        assert_eq!(batcher.len(), 10);
        assert_eq!(batcher.take_dropped(), 0);
    }

    #[test]
    fn drops_oldest_on_overflow() {
        let mut batcher = BoundedBatcher::new(3);
        for i in 0..6 {
            batcher.push(line(i));
        }
        assert_eq!(batcher.len(), 3);
        assert_eq!(batcher.take_dropped(), 3);
        // The surviving lines are the newest: 3, 4, 5.
        let drained = batcher.drain(10);
        assert_eq!(
            drained
                .iter()
                .map(|l| l.message.as_str())
                .collect::<Vec<_>>(),
            vec!["line 3", "line 4", "line 5"]
        );
    }

    #[test]
    fn drain_is_bounded_by_count() {
        let mut batcher = BoundedBatcher::new(10);
        for i in 0..5 {
            batcher.push(line(i));
        }
        let first = batcher.drain(2);
        assert_eq!(first.len(), 2);
        assert_eq!(first[0].message, "line 0");
        assert_eq!(batcher.len(), 3);
        assert!(batcher.drain(0).is_empty());
    }

    #[test]
    fn total_dropped_tracked_across_reports() {
        let mut batcher = BoundedBatcher::new(2);
        for i in 0..5 {
            batcher.push(line(i));
        }
        let _ = batcher.take_dropped(); // 3
        for _ in 0..2 {
            batcher.push(line(9));
        }
        assert_eq!(batcher.take_dropped(), 2);
        assert_eq!(batcher.take_dropped(), 0); // reset after take
        assert_eq!(batcher.total_dropped(), 5);
    }

    #[test]
    fn test_drain_within_respects_item_and_byte_bounds() {
        let mut b: BoundedBatcher<u32> = BoundedBatcher::new(10);
        for i in 1..=6 {
            b.push(i);
        }
        let size = |n: &u32| *n as usize;

        // Six items of 1..6 bytes: 1 + 2 + 3 + 4 = 10 fits, 15 does not.
        assert_eq!(b.drain_within(6, 10, size), vec![1, 2, 3, 4]);
        // The item bound wins when it is the tighter one.
        assert_eq!(b.drain_within(1, 100, size), vec![5]);
        // The first item is taken even when it alone is over the byte bound.
        assert_eq!(b.drain_within(6, 1, size), vec![6]);
        assert!(b.drain_within(6, 1, size).is_empty());
        assert!(b.drain_within(0, 100, size).is_empty());
    }

    #[test]
    fn min_capacity_is_one() {
        let mut batcher = BoundedBatcher::new(0);
        batcher.push(line(1));
        batcher.push(line(2));
        assert_eq!(batcher.len(), 1);
    }

    #[test]
    fn test_requeue_front_keeps_order_and_bounds() {
        let mut b: BoundedBatcher<u32> = BoundedBatcher::new(5);
        for i in 0..4 {
            b.push(i);
        }
        let first = b.drain(2);
        b.push(4);
        b.requeue_front(first);
        assert_eq!(b.drain(10), vec![0, 1, 2, 3, 4]);

        for i in 10..14 {
            b.push(i);
        }
        b.requeue_front(vec![1, 2, 3]);
        assert_eq!(b.take_dropped(), 2);
        assert_eq!(b.drain(10), vec![3, 10, 11, 12, 13]);
    }
}
