use std::{
    io,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
    time::Duration,
};

use async_trait::async_trait;
use hickory_net::NetError;
use hickory_proto::{op, rr};
// Follows tokio's clock, which the batch deadline uses.
use tokio::time::Instant;

use crate::app::dns::{
    Client, QueryTypeCounts, ResolverStats, ThreadSafeDNSClient, UpstreamStats,
    helper::is_server_failure,
};

#[derive(Default)]
pub(super) struct ResolverCounters {
    queries: AtomicU64,
    a_queries: AtomicU64,
    aaaa_queries: AtomicU64,
    pub cache_hits: AtomicU64,
    upstream_queries: AtomicU64,
    failures: AtomicU64,
    timeouts: AtomicU64,
    nxdomain: AtomicU64,
    servfail: AtomicU64,
    pub fallback_queries: AtomicU64,
    upstream_duration_us_total: AtomicU64,
    upstream_durations: LatencyHistogram,
    /// One per configured nameserver.
    upstreams: Vec<Arc<UpstreamCounters>>,
}

impl ResolverCounters {
    /// Wraps `clients` so each one counts its own exchanges.
    pub fn count_upstreams(
        &mut self,
        clients: Vec<ThreadSafeDNSClient>,
    ) -> Vec<ThreadSafeDNSClient> {
        clients
            .into_iter()
            .map(|inner| {
                let counters = Arc::new(UpstreamCounters::new(inner.id()));
                self.upstreams.push(counters.clone());
                Arc::new(CountedClient { inner, counters }) as ThreadSafeDNSClient
            })
            .collect()
    }

    pub fn note_query(&self, query: &op::Query) {
        self.queries.fetch_add(1, Relaxed);
        match query.query_type() {
            rr::RecordType::A => self.a_queries.fetch_add(1, Relaxed),
            rr::RecordType::AAAA => self.aaaa_queries.fetch_add(1, Relaxed),
            _ => 0,
        };
    }

    /// Returns whether the resolution failed.
    pub fn note_resolution(
        &self,
        result: &anyhow::Result<op::Message>,
        elapsed: Duration,
    ) -> bool {
        self.upstream_queries.fetch_add(1, Relaxed);
        self.upstream_duration_us_total
            .fetch_add(micros(elapsed), Relaxed);
        self.upstream_durations.record(elapsed);
        if let Ok(msg) = result {
            match msg.metadata.response_code {
                op::ResponseCode::NXDomain => self.nxdomain.fetch_add(1, Relaxed),
                op::ResponseCode::ServFail => self.servfail.fetch_add(1, Relaxed),
                _ => 0,
            };
        }
        let outcome = Outcome::of(result);
        if outcome == Outcome::TimedOut {
            self.timeouts.fetch_add(1, Relaxed);
        }
        let failed = outcome != Outcome::Answered;
        if failed {
            self.failures.fetch_add(1, Relaxed);
        }
        failed
    }

    pub fn snapshot(&self) -> ResolverStats {
        let mut upstreams: Vec<UpstreamStats> = Vec::new();
        for counters in &self.upstreams {
            let next = counters.snapshot();
            // The same nameserver can be listed for several policies.
            match upstreams.iter_mut().find(|u| u.name == next.name) {
                Some(same) => same.merge(&next),
                None => upstreams.push(next),
            }
        }
        let queries = self.queries.load(Relaxed);
        let a = self.a_queries.load(Relaxed);
        let aaaa = self.aaaa_queries.load(Relaxed);
        ResolverStats {
            queries,
            queries_by_type: QueryTypeCounts {
                a,
                aaaa,
                other: queries.saturating_sub(a + aaaa),
            },
            cache_hits: self.cache_hits.load(Relaxed),
            upstream_queries: self.upstream_queries.load(Relaxed),
            failures: self.failures.load(Relaxed),
            upstream_attempt_failures: upstreams.iter().map(|u| u.failures).sum(),
            timeouts: self.timeouts.load(Relaxed),
            nxdomain: self.nxdomain.load(Relaxed),
            servfail: self.servfail.load(Relaxed),
            fallback_queries: self.fallback_queries.load(Relaxed),
            upstream_duration_us_total: self
                .upstream_duration_us_total
                .load(Relaxed),
            upstream_duration_ms_p50: self.upstream_durations.percentile(0.5),
            upstream_duration_ms_p95: self.upstream_durations.percentile(0.95),
            upstreams,
        }
    }
}

#[derive(PartialEq)]
enum Outcome {
    Answered,
    Failed,
    TimedOut,
}

impl Outcome {
    fn of(result: &anyhow::Result<op::Message>) -> Self {
        match result {
            Ok(msg) if !is_server_failure(msg) => Self::Answered,
            Ok(_) => Self::Failed,
            Err(err) if is_timeout(err) => Self::TimedOut,
            Err(_) => Self::Failed,
        }
    }
}

/// Whether a failed exchange timed out, from the error types in its chain.
pub(super) fn is_timeout(err: &anyhow::Error) -> bool {
    err.chain().any(|e| {
        e.downcast_ref::<NetError>().is_some_and(|e| match e {
            NetError::Timeout => true,
            NetError::Io(io) => io.kind() == io::ErrorKind::TimedOut,
            _ => false,
        }) || e
            .downcast_ref::<io::Error>()
            .is_some_and(|e| e.kind() == io::ErrorKind::TimedOut)
            || e.is::<tokio::time::error::Elapsed>()
    })
}

fn micros(elapsed: Duration) -> u64 {
    u64::try_from(elapsed.as_micros()).unwrap_or(u64::MAX)
}

struct UpstreamCounters {
    name: String,
    successes: AtomicU64,
    failures: AtomicU64,
    timeouts: AtomicU64,
    duration_us_total: AtomicU64,
}

impl UpstreamCounters {
    fn new(name: String) -> Self {
        Self {
            name,
            successes: Default::default(),
            failures: Default::default(),
            timeouts: Default::default(),
            duration_us_total: Default::default(),
        }
    }

    fn record(&self, result: &anyhow::Result<op::Message>, elapsed: Duration) {
        self.duration_us_total.fetch_add(micros(elapsed), Relaxed);
        let counter = match Outcome::of(result) {
            Outcome::Answered => &self.successes,
            Outcome::TimedOut => {
                self.timeouts.fetch_add(1, Relaxed);
                &self.failures
            }
            Outcome::Failed => &self.failures,
        };
        counter.fetch_add(1, Relaxed);
    }

    fn snapshot(&self) -> UpstreamStats {
        UpstreamStats::new(
            self.name.clone(),
            self.successes.load(Relaxed),
            self.failures.load(Relaxed),
            self.timeouts.load(Relaxed),
            self.duration_us_total.load(Relaxed),
        )
    }
}

/// Counts one nameserver's exchanges. An exchange dropped because another
/// nameserver answered first is not counted; one dropped at the batch
/// deadline counts as a timeout.
struct CountedClient {
    inner: ThreadSafeDNSClient,
    counters: Arc<UpstreamCounters>,
}

impl std::fmt::Debug for CountedClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.inner.fmt(f)
    }
}

#[async_trait]
impl Client for CountedClient {
    fn id(&self) -> String {
        self.inner.id()
    }

    async fn exchange(&self, msg: &op::Message) -> anyhow::Result<op::Message> {
        let mut attempt = Attempt {
            counters: &self.counters,
            started: Instant::now(),
            finished: false,
        };
        let result = self.inner.exchange(msg).await;
        attempt.finished = true;
        self.counters.record(&result, attempt.started.elapsed());
        result
    }

    async fn reset(&self) {
        self.inner.reset().await
    }
}

struct Attempt<'a> {
    counters: &'a UpstreamCounters,
    started: Instant,
    finished: bool,
}

impl Drop for Attempt<'_> {
    fn drop(&mut self) {
        // The batch deadline starts just before the attempt does.
        let elapsed = self.started.elapsed();
        if !self.finished
            && elapsed + Duration::from_millis(100) >= super::BATCH_TIMEOUT
        {
            self.counters
                .duration_us_total
                .fetch_add(micros(elapsed), Relaxed);
            self.counters.timeouts.fetch_add(1, Relaxed);
            self.counters.failures.fetch_add(1, Relaxed);
        }
    }
}

/// Upper bounds in milliseconds; the last bucket holds everything slower.
const BUCKET_BOUNDS_MS: [f64; 15] = [
    1.0, 2.0, 5.0, 10.0, 20.0, 50.0, 100.0, 200.0, 500.0, 1_000.0, 2_000.0, 5_000.0,
    10_000.0, 20_000.0, 30_000.0,
];

/// Fixed-size latency histogram: percentiles without keeping samples.
#[derive(Default)]
struct LatencyHistogram {
    buckets: [AtomicU64; BUCKET_BOUNDS_MS.len() + 1],
}

impl LatencyHistogram {
    fn record(&self, elapsed: Duration) {
        let ms = elapsed.as_secs_f64() * 1_000.0;
        let index = BUCKET_BOUNDS_MS
            .iter()
            .position(|bound| ms <= *bound)
            .unwrap_or(BUCKET_BOUNDS_MS.len());
        self.buckets[index].fetch_add(1, Relaxed);
    }

    /// Interpolated within the bucket the percentile falls in.
    fn percentile(&self, quantile: f64) -> Option<f64> {
        let counts = self.buckets.each_ref().map(|b| b.load(Relaxed));
        let total: u64 = counts.iter().sum();
        if total == 0 {
            return None;
        }
        let rank = quantile * total as f64;
        let mut below = 0;
        for (index, count) in counts.into_iter().enumerate() {
            if count > 0 && (below + count) as f64 >= rank {
                let lower = index
                    .checked_sub(1)
                    .map_or(0.0, |prev| BUCKET_BOUNDS_MS[prev]);
                let Some(upper) = BUCKET_BOUNDS_MS.get(index) else {
                    return Some(lower);
                };
                let within = (rank - below as f64) / count as f64;
                return Some(lower + (upper - lower) * within.clamp(0.0, 1.0));
            }
            below += count;
        }
        BUCKET_BOUNDS_MS.last().copied()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn percentiles_come_from_the_buckets() {
        let histogram = LatencyHistogram::default();
        assert_eq!(histogram.percentile(0.5), None);
        for ms in [3, 4, 4, 4, 4, 4, 4, 4, 4, 300] {
            histogram.record(Duration::from_millis(ms));
        }
        // Nine of ten samples are in the 2-5 ms bucket.
        let p50 = histogram.percentile(0.5);
        assert!(p50.is_some_and(|p| (2.0..=5.0).contains(&p)), "{p50:?}");
        let p95 = histogram.percentile(0.95);
        assert!(p95.is_some_and(|p| (200.0..=500.0).contains(&p)), "{p95:?}");

        histogram.record(Duration::from_secs(60));
        assert_eq!(histogram.percentile(1.0), Some(30_000.0));
    }

    #[test]
    fn timeouts_are_found_by_type() {
        assert!(is_timeout(&anyhow::Error::new(NetError::Timeout)));
        assert!(is_timeout(
            &anyhow::Error::new(io::Error::from(io::ErrorKind::TimedOut))
                .context("query")
        ));
        assert!(!is_timeout(&anyhow::anyhow!("request timed out")));
        assert!(!is_timeout(&anyhow::Error::new(io::Error::from(
            io::ErrorKind::ConnectionRefused
        ))));
    }
}
