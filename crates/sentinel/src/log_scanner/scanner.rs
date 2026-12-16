//! Batching orchestrator for the log pipeline.
//!
//! `Scanner` consumes `TailEvent`s from the tailer, runs each line through
//! the [`Pipeline`], and flushes batches of `InsertLogEntry` to a
//! [`LogSink`] (the gRPC forwarding sink in the daemon, an in-memory
//! collector in tests). Batching policy: flush at `BATCH_SIZE` entries or every
//! `BATCH_INTERVAL`, whichever comes first; a final flush happens on
//! shutdown.
//!
//! What is waiting for a flush is bounded by count and by bytes: past either
//! bound the oldest entries are dropped and counted, so a hub outage can
//! never grow the batch into one the hub refuses for its size. After a failed
//! flush the scanner waits one flush interval before trying again.

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::mpsc::Receiver;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use tracing::{error, info, warn};

use crate::db::models::InsertLogEntry;
use crate::error::SentinelError;
use crate::log_scanner::pipeline::{BoxFuture, Pipeline};
use crate::log_scanner::tailer::TailEvent;

/// Flush a batch after this many entries.
pub const BATCH_SIZE: usize = 100;
/// ...or on this timer, whichever comes first.
pub const BATCH_INTERVAL: Duration = Duration::from_secs(1);

/// Persists a batch of log entries.
pub trait LogSink: Send + Sync {
    /// Insert the entries, returning how many were written.
    fn insert_batch<'s>(
        &'s self,
        entries: &'s [InsertLogEntry],
    ) -> BoxFuture<'s, Result<usize, SentinelError>>;
}

/// Consumes tail events, processes them with the pipeline, and batches
/// writes to the sink.
pub struct Scanner {
    pipeline: Arc<Pipeline>,
    cancel_token: CancellationToken,
    batch_size: usize,
    batch_interval: Option<Duration>,
    /// Most entries kept between flushes; past it the oldest are dropped.
    max_pending: usize,
}

impl Scanner {
    /// Scanner with the default batching policy.
    #[must_use]
    pub fn new(pipeline: Arc<Pipeline>) -> Self {
        Self::with_batching(pipeline, BATCH_SIZE, Some(BATCH_INTERVAL))
    }

    /// Scanner with an explicit batching policy. `batch_interval: None`
    /// disables timer-based flushing (size and shutdown flushes only) —
    /// used by tests for deterministic behaviour.
    #[must_use]
    pub fn with_batching(
        pipeline: Arc<Pipeline>,
        batch_size: usize,
        batch_interval: Option<Duration>,
    ) -> Self {
        Self::with_cancel(
            pipeline,
            batch_size,
            batch_interval,
            CancellationToken::new(),
        )
    }

    /// Like [`Self::with_batching`], but the scanner stops when the
    /// provided external token is cancelled (e.g. the daemon's shutdown
    /// signal), still performing the final flush.
    #[must_use]
    pub fn with_cancel(
        pipeline: Arc<Pipeline>,
        batch_size: usize,
        batch_interval: Option<Duration>,
        cancel_token: CancellationToken,
    ) -> Self {
        Self {
            pipeline,
            cancel_token,
            batch_size,
            batch_interval,
            // Never more than the hub accepts in one request.
            max_pending: crate::wire::MAX_LINES_PER_REQUEST,
        }
    }

    /// Request a stop; the current batch is flushed before `run` returns.
    pub fn stop(&self) {
        self.cancel_token.cancel();
    }

    /// A clone of the cancel token, for callers that need to stop the
    /// scanner without keeping a `&Scanner` alive.
    #[must_use]
    pub fn cancel_token(&self) -> CancellationToken {
        self.cancel_token.clone()
    }

    /// Run until the cancel token fires or the event stream ends.
    pub async fn run<S: LogSink>(
        self,
        mut rx: Receiver<TailEvent>,
        sink: &S,
    ) -> Result<(), SentinelError> {
        let mut batch: Vec<InsertLogEntry> = Vec::with_capacity(self.batch_size);
        let mut pending = Pending::default();
        // Set when a flush fails; no new attempt is made before it.
        let mut retry_at: Option<Instant> = None;
        let backoff = self.batch_interval.unwrap_or(BATCH_INTERVAL);
        let mut flush_interval = self.batch_interval.map(tokio::time::interval);

        info!("scanner started");

        loop {
            let event = tokio::select! {
                // In-flight events win over cancellation so that lines
                // already in the channel are still processed at shutdown.
                biased;
                Some(event) = rx.recv() => Some(event),
                () = self.cancel_token.cancelled() => None,
                _ = async {
                    match &mut flush_interval {
                        Some(interval) => interval.tick().await,
                        None => std::future::pending().await,
                    }
                } => {
                    if retry_at.is_none_or(|at| Instant::now() >= at) {
                        Self::flush_batch(sink, &mut batch, &mut pending, &mut retry_at, backoff)
                            .await;
                    }
                    pending.report_dropped();
                    continue;
                }
            };

            let Some(event) = event else {
                // Cancelled: final flush so no processed entries are lost.
                Self::flush_batch(sink, &mut batch, &mut pending, &mut retry_at, backoff).await;
                pending.report_dropped();
                info!("scanner stopped");
                break;
            };

            match event {
                Ok(line) => match self.pipeline.process_line(&line).await {
                    Ok(Some(entry)) => pending.push(&mut batch, entry, self.max_pending),
                    // Empty/declined lines are expected, not errors.
                    Ok(None) => {}
                    Err(e) => warn!("failed to process line: {e}"),
                },
                Err(e) => error!("tailer error: {e}"),
            }

            let full = batch.len() >= self.batch_size || pending.bytes >= FLUSH_BYTES;
            if full && retry_at.is_none_or(|at| Instant::now() >= at) {
                Self::flush_batch(sink, &mut batch, &mut pending, &mut retry_at, backoff).await;
            }
        }

        Ok(())
    }

    /// Sends the waiting entries. On success nothing is left to send; on
    /// failure they are put back and `retry_at` is set, so the next attempt
    /// waits one backoff instead of firing again on the very next line.
    async fn flush_batch<S: LogSink>(
        sink: &S,
        batch: &mut Vec<InsertLogEntry>,
        pending: &mut Pending,
        retry_at: &mut Option<Instant>,
        backoff: Duration,
    ) {
        if batch.is_empty() {
            return;
        }

        let count = batch.len();
        let entries = std::mem::take(batch);
        pending.bytes = 0;

        match sink.insert_batch(&entries).await {
            Ok(inserted) => {
                info!("flushed {count} log entries ({inserted} inserted)");
                *retry_at = None;
            }
            Err(e) => {
                error!("failed to flush batch: {e}");
                pending.restore(batch, entries);
                *retry_at = Some(Instant::now() + backoff);
            }
        }
    }
}

/// A batch is sent once it holds this many bytes (well under what the hub
/// accepts), so no single flush grows large while entries keep arriving.
const FLUSH_BYTES: usize = crate::wire::MAX_BATCH_BYTES / 2;

/// The wire size an entry adds to a batch: its text fields plus an
/// allowance for the fixed fields.
fn entry_bytes(entry: &InsertLogEntry) -> usize {
    entry.message.len()
        + entry.raw_line.as_ref().map_or(0, String::len)
        + entry.request_path.as_ref().map_or(0, String::len)
        + entry.noise_reason.as_ref().map_or(0, String::len)
        + entry
            .threat_categories
            .iter()
            .map(String::len)
            .sum::<usize>()
        + 128
}

/// The entries waiting for a flush, and what had to be dropped.
#[derive(Default)]
struct Pending {
    /// Sum of the waiting entries' wire sizes.
    bytes: usize,
    /// Entries dropped since the last report, and since the daemon started.
    dropped: u64,
    total_dropped: u64,
}

impl Pending {
    /// Adds `entry`, dropping the oldest past the count or the byte bound,
    /// so the batch can never grow into one the hub refuses for its size.
    /// An entry larger than a whole request on its own is dropped at once.
    fn push(&mut self, batch: &mut Vec<InsertLogEntry>, entry: InsertLogEntry, max_pending: usize) {
        let bytes = entry_bytes(&entry);
        if bytes > crate::wire::MAX_BATCH_BYTES {
            warn!(bytes, "dropped a log entry larger than a whole request");
            self.dropped += 1;
            self.total_dropped += 1;
            return;
        }
        batch.push(entry);
        self.bytes += bytes;
        while batch.len() > max_pending || self.bytes > crate::wire::MAX_BATCH_BYTES {
            let removed = batch.remove(0);
            self.bytes = self.bytes.saturating_sub(entry_bytes(&removed));
            self.dropped += 1;
            self.total_dropped += 1;
        }
    }

    /// Puts a batch that failed to send back.
    fn restore(&mut self, batch: &mut Vec<InsertLogEntry>, entries: Vec<InsertLogEntry>) {
        self.bytes = entries.iter().map(entry_bytes).sum();
        *batch = entries;
    }

    /// Logs the drops since the last report.
    fn report_dropped(&mut self) {
        if self.dropped > 0 {
            warn!(
                dropped = self.dropped,
                total_dropped = self.total_dropped,
                "scanner dropped the oldest log entries (hub unreachable or refusing)"
            );
            self.dropped = 0;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::log_scanner::classifier::Classifier;
    use crate::log_scanner::filter::NoiseFilter;
    use crate::log_scanner::pipeline::{InMemoryServiceResolver, ParserRegistry};
    use crate::log_scanner::tailer::TailLine;
    use std::path::PathBuf;
    use std::sync::Mutex;

    /// Collects flushed batches in memory.
    #[derive(Default)]
    struct FakeSink {
        batches: Arc<Mutex<Vec<Vec<InsertLogEntry>>>>,
    }

    impl LogSink for FakeSink {
        fn insert_batch<'s>(
            &'s self,
            entries: &'s [InsertLogEntry],
        ) -> BoxFuture<'s, Result<usize, SentinelError>> {
            let snapshot = entries.to_vec();
            let batches = self.batches.clone();
            Box::pin(async move {
                let len = snapshot.len();
                batches.lock().unwrap().push(snapshot);
                Ok(len)
            })
        }
    }

    fn test_pipeline() -> Arc<Pipeline> {
        Arc::new(Pipeline::new(
            ParserRegistry::default_registry(),
            Arc::new(NoiseFilter::new()),
            Arc::new(Classifier::new()),
            Arc::new(InMemoryServiceResolver::new()),
        ))
    }

    fn nginx_line(i: u64) -> TailLine {
        TailLine {
            file_path: PathBuf::from("/var/log/nginx/app.example.com-access.log"),
            line: format!(
                "10.0.0.1 - - [01/Jan/2025:00:00:00 +0000] \"GET /{i} HTTP/1.1\" 200 15 \"-\" \"curl/8.0\" \"app.example.com\" 0.1"
            ),
            byte_offset: i,
        }
    }

    async fn wait_for_batches(sink: &FakeSink, n: usize) -> bool {
        for _ in 0..250 {
            if sink.batches.lock().unwrap().len() >= n {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        false
    }

    #[tokio::test]
    async fn test_scanner_stop_cancels() {
        let scanner = Scanner::new(test_pipeline());
        scanner.stop();
        assert!(scanner.cancel_token.is_cancelled());
    }

    #[tokio::test]
    async fn test_scanner_flushes_at_batch_size_and_on_shutdown() {
        // No timer: only size- and shutdown-based flushes can happen.
        let scanner = Scanner::with_batching(test_pipeline(), BATCH_SIZE, None);
        let cancel = scanner.cancel_token();
        let sink = Arc::new(FakeSink::default());
        let (tx, rx) = tokio::sync::mpsc::channel(2 * BATCH_SIZE);

        let sink2 = sink.clone();
        let handle = tokio::spawn(async move { scanner.run(rx, sink2.as_ref()).await });

        // BATCH_SIZE lines trigger a size-based flush.
        for i in 0..BATCH_SIZE as u64 {
            tx.send(Ok::<TailLine, SentinelError>(nginx_line(i)))
                .await
                .unwrap();
        }
        assert!(
            wait_for_batches(&sink, 1).await,
            "expected a size-based flush"
        );
        assert_eq!(sink.batches.lock().unwrap()[0].len(), BATCH_SIZE);

        // One more line, then shutdown: it is flushed by the final flush.
        tx.send(Ok(nginx_line(BATCH_SIZE as u64))).await.unwrap();
        cancel.cancel();
        handle.await.unwrap().unwrap();

        let batches = sink.batches.lock().unwrap();
        assert_eq!(batches.len(), 2);
        assert_eq!(batches[1].len(), 1);
    }

    #[tokio::test]
    async fn test_scanner_empty_batch_does_not_flush() {
        let scanner = Scanner::new(test_pipeline());
        let cancel = scanner.cancel_token();
        let sink = Arc::new(FakeSink::default());
        let (tx, rx) = tokio::sync::mpsc::channel(4);

        let sink2 = sink.clone();
        let handle = tokio::spawn(async move { scanner.run(rx, sink2.as_ref()).await });
        drop(tx);
        cancel.cancel();
        handle.await.unwrap().unwrap();

        // Cancelling with an empty batch must not produce a write.
        assert!(sink.batches.lock().unwrap().is_empty());
    }

    /// Refuses the first `failures` batches, then records the sizes of the
    /// rest. Counts every attempt.
    #[derive(Default)]
    struct FlakySink {
        failures: Mutex<usize>,
        attempts: Mutex<usize>,
        delivered: Mutex<Vec<usize>>,
    }

    impl LogSink for FlakySink {
        fn insert_batch<'s>(
            &'s self,
            entries: &'s [InsertLogEntry],
        ) -> BoxFuture<'s, Result<usize, SentinelError>> {
            Box::pin(async move {
                *self.attempts.lock().unwrap() += 1;
                let mut failures = self.failures.lock().unwrap();
                if *failures > 0 {
                    *failures -= 1;
                    return Err(SentinelError::ServiceError("hub away".into()));
                }
                drop(failures);
                self.delivered.lock().unwrap().push(entries.len());
                Ok(entries.len())
            })
        }
    }

    async fn wait_for_attempts(sink: &FlakySink, n: usize) -> bool {
        for _ in 0..250 {
            if *sink.attempts.lock().unwrap() >= n {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        false
    }

    fn test_entry(message: &str) -> InsertLogEntry {
        InsertLogEntry {
            service_id: None,
            timestamp: chrono::Utc::now(),
            level: "info".to_string(),
            message: message.to_string(),
            raw_line: None,
            client_ip: None,
            request_path: None,
            status_code: None,
            response_time_ms: None,
            is_noise: false,
            noise_reason: None,
            threat_level: "none".to_string(),
            threat_categories: vec![],
            source_host: None,
        }
    }

    /// A failed flush is not retried on every following line: the entries
    /// wait for one backoff and then go out together.
    #[tokio::test(start_paused = true)]
    async fn test_failed_flush_waits_out_the_backoff_before_retrying() {
        // No timer: only lines (and shutdown) can trigger a flush.
        let scanner = Scanner::with_batching(test_pipeline(), 2, None);
        let cancel = scanner.cancel_token();
        let sink = Arc::new(FlakySink {
            failures: Mutex::new(1),
            ..FlakySink::default()
        });
        let (tx, rx) = tokio::sync::mpsc::channel(64);

        let sink2 = sink.clone();
        let handle = tokio::spawn(async move { scanner.run(rx, sink2.as_ref()).await });

        // Two lines fill a batch; the hub refuses it.
        for i in 0..2 {
            tx.send(Ok::<TailLine, SentinelError>(nginx_line(i)))
                .await
                .unwrap();
        }
        assert!(
            wait_for_attempts(&sink, 1).await,
            "the first flush was attempted"
        );

        // Lines that arrive during the backoff are buffered, not retried.
        for i in 2..6 {
            tx.send(Ok(nginx_line(i))).await.unwrap();
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(
            *sink.attempts.lock().unwrap(),
            1,
            "no retry inside the backoff"
        );
        assert!(sink.delivered.lock().unwrap().is_empty());

        // After the backoff the next line retries and delivers everything.
        tokio::time::advance(BATCH_INTERVAL).await;
        tx.send(Ok(nginx_line(6))).await.unwrap();
        assert!(wait_for_attempts(&sink, 2).await, "the retry happened");

        cancel.cancel();
        handle.await.unwrap().unwrap();
        assert_eq!(*sink.delivered.lock().unwrap(), vec![7usize]);
    }

    /// While flushes keep failing, the waiting batch stays within what the
    /// hub accepts in one request: the oldest entries are dropped.
    #[tokio::test(start_paused = true)]
    async fn test_waiting_batch_is_bounded_while_flushes_fail() {
        let scanner = Scanner::with_batching(test_pipeline(), 2, None);
        let cancel = scanner.cancel_token();
        let sink = Arc::new(FlakySink {
            failures: Mutex::new(usize::MAX),
            ..FlakySink::default()
        });
        let (tx, rx) = tokio::sync::mpsc::channel(64);

        let sink2 = sink.clone();
        let handle = tokio::spawn(async move { scanner.run(rx, sink2.as_ref()).await });

        let cap = crate::wire::MAX_LINES_PER_REQUEST;
        for i in 0..(cap + 40) as u64 {
            tx.send(Ok(nginx_line(i))).await.unwrap();
        }
        assert!(
            wait_for_attempts(&sink, 1).await,
            "the first flush was attempted"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(
            *sink.attempts.lock().unwrap(),
            1,
            "at most one attempt per backoff"
        );

        // The hub recovers: what goes out is no larger than one request.
        *sink.failures.lock().unwrap() = 0;
        tokio::time::advance(BATCH_INTERVAL).await;
        tx.send(Ok(nginx_line(cap as u64 + 40))).await.unwrap();
        assert!(wait_for_attempts(&sink, 2).await, "the retry happened");

        cancel.cancel();
        handle.await.unwrap().unwrap();
        assert_eq!(*sink.delivered.lock().unwrap(), vec![cap]);
    }

    #[test]
    fn test_pending_drops_oldest_past_the_count_bound() {
        let mut batch = Vec::new();
        let mut pending = Pending::default();
        for i in 0..5 {
            pending.push(&mut batch, test_entry(&format!("entry {i}")), 3);
        }

        let kept: Vec<String> = batch.iter().map(|e| e.message.clone()).collect();
        assert_eq!(kept, vec!["entry 2", "entry 3", "entry 4"]);
        assert_eq!((pending.dropped, pending.total_dropped), (2, 2));
        assert_eq!(pending.bytes, batch.iter().map(entry_bytes).sum::<usize>());
    }

    #[test]
    fn test_pending_drops_an_entry_larger_than_a_whole_request() {
        let mut batch = Vec::new();
        let mut pending = Pending::default();
        let huge = test_entry(&"x".repeat(crate::wire::MAX_BATCH_BYTES));
        pending.push(&mut batch, huge, 3);

        assert!(batch.is_empty());
        assert_eq!(
            (pending.dropped, pending.total_dropped, pending.bytes),
            (1, 1, 0)
        );
    }
}
