use super::dns::ThreadSafeDNSResolver;
use crate::{
    app::net::{DEFAULT_OUTBOUND_INTERFACE, OutboundInterface, SocketMark},
    common::{
        errors::{IntoIoResultExt as _, new_io_error},
        singleflight::SingleFlight,
        timed_future::TimedFuture,
        tls::GLOBAL_ROOT_STORE,
        utils::serialize_duration,
    },
    proxy::{AnyOutboundHandler, OutboundType},
    session::Session,
};
use anyhow::Context;
use bytes::Bytes;
use chrono::{DateTime, Utc};
use futures::{StreamExt, stream::FuturesUnordered};
use http_body_util::Empty;
use hyper::Request;
use hyper_util::rt::TokioIo;
use portable_atomic::AtomicU64;
use serde::Serialize;
use std::{
    collections::{HashMap, VecDeque},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::sync::{RwLock, Semaphore};
use tokio_util::sync::CancellationToken;
use tracing::{debug, instrument, trace, warn};

pub mod healthcheck;
pub mod providers;

type UrlTestResult = Result<(Duration, Duration), (std::io::ErrorKind, String)>;
/// Handler identity, proxy name, URL, timeout. The identity keeps a
/// replacement handler with the same name from joining the old one's test.
type UrlTestKey = (usize, String, String, Duration);
type FinishedUrlTest = (std::time::Instant, UrlTestResult);

/// Finished tests are kept this long so automatic checks can reuse them.
const URL_TEST_RETENTION: Duration = Duration::from_secs(3600);
#[derive(Clone, Serialize)]
pub struct DelayHistory {
    time: DateTime<Utc>,
    #[serde(serialize_with = "serialize_duration")]
    delay: Duration,
}

#[derive(Default)]
struct ProxyState {
    alive: AtomicBool,
    delay_history: VecDeque<DelayHistory>,
    /// Consecutive failure count for fixed-interval backoff.
    /// Incremented on failure, reset to 0 on success.
    /// Used by `check()` to skip dead proxies: after 3+ consecutive
    /// failures, a proxy is tested only every `backoff_rounds` rounds
    /// (default 12 rounds, configurable via CLASH_RS_BACKOFF_ROUNDS env var).
    /// This minimizes the impact of permanently-dead nodes (e.g. AnyTLS
    /// servers that are down) while still detecting when they come back.
    consecutive_failures: u32,
    /// Last healthcheck round (global `check_round`) this proxy was tested
    /// in. Lets url-test groups notice a new round of results.
    last_test_round: u64,
    /// Automatic checks that included this proxy but skipped it since it was
    /// last tested. Drives the backoff together with `consecutive_failures`.
    rounds_since_test: u64,
    /// When `rounds_since_test` last advanced or the proxy was last tested.
    /// Checks within their `max_age` of it don't count another round.
    last_round_at: Option<tokio::time::Instant>,
}

/// ProxyManager is the latency registry.
#[derive(Clone)]
pub struct ProxyManager {
    pub(crate) unified_delay: Arc<AtomicBool>,
    default_interface: Arc<RwLock<Option<OutboundInterface>>>,
    proxy_state: Arc<RwLock<HashMap<String, ProxyState>>>,
    dns_resolver: ThreadSafeDNSResolver,
    /// Firewall Mark for url test
    fw_mark: Option<SocketMark>,
    /// Monotonically increasing counter, incremented each time `check()` is
    /// called. The backoff itself is counted per proxy
    /// (`ProxyState::rounds_since_test`), so checks of other groups don't
    /// shorten it.
    check_round: Arc<AtomicU64>,
    /// Rounds to wait before re-testing a consistently-failing proxy (cf>=3).
    /// Configurable via `CLASH_RS_BACKOFF_ROUNDS` env var (default 12 rounds).
    /// A dead proxy is tested once every N rounds; if it succeeds,
    /// `consecutive_failures` resets to 0 and normal per-round testing resumes.
    backoff_rounds: u64,
    /// Shared semaphore limiting concurrent healthcheck requests across all
    /// groups and providers.
    /// Configurable via `CLASH_RS_HEALTHCHECK_CONCURRENCY` env var (default 8).
    /// Limits CPU/memory burst on low-RAM routers when many proxies are alive.
    check_semaphore: Arc<Semaphore>,
    /// See [`ProxyManager::shutdown_token`].
    shutdown: CancellationToken,
    url_tests: Arc<SingleFlight<UrlTestKey, UrlTestResult>>,
    finished_url_tests: Arc<std::sync::Mutex<HashMap<UrlTestKey, FinishedUrlTest>>>,
}

#[derive(Clone, Default)]
pub struct SiteTuning {
    pub delay_weight: Option<f64>,
    pub packet_loss_weight: Option<f64>,
    pub rtt_weight: Option<f64>,
    pub alive_penalty: Option<f64>,
}

/// See [`ProxyManager::health_metrics`].
#[derive(Default)]
pub(crate) struct HealthMetrics {
    pub alive: bool,
    /// `None` while the proxy is dead.
    pub last_delay: Option<Duration>,
    pub packet_loss: Option<f64>,
    pub rtt: Option<f64>,
}

fn packet_loss(history: &VecDeque<DelayHistory>) -> Option<f64> {
    if history.is_empty() {
        return None;
    }
    let failed_count = history.iter().filter(|x| x.delay.is_zero()).count();
    Some(failed_count as f64 / history.len() as f64)
}

fn rtt(history: &VecDeque<DelayHistory>) -> Option<f64> {
    let (sum, n) = history
        .iter()
        .filter(|x| !x.delay.is_zero())
        .fold((0.0, 0usize), |(sum, n), x| {
            (sum + x.delay.as_millis_f64(), n + 1)
        });
    (n > 0).then(|| sum / n as f64)
}

fn into_io_result(r: UrlTestResult) -> std::io::Result<(Duration, Duration)> {
    r.map_err(|(kind, msg)| std::io::Error::new(kind, msg))
}

impl ProxyManager {
    pub fn new(
        dns_resolver: ThreadSafeDNSResolver,
        fw_mark: Option<SocketMark>,
    ) -> Self {
        Self::with_interface(
            dns_resolver,
            fw_mark,
            false,
            DEFAULT_OUTBOUND_INTERFACE.clone(),
        )
    }

    pub(crate) fn with_interface(
        dns_resolver: ThreadSafeDNSResolver,
        fw_mark: Option<SocketMark>,
        unified_delay: bool,
        default_interface: Arc<RwLock<Option<OutboundInterface>>>,
    ) -> Self {
        let backoff_rounds = std::env::var("CLASH_RS_BACKOFF_ROUNDS")
            .ok()
            .and_then(|s| s.parse().ok())
            .filter(|v: &u64| *v > 0)
            .unwrap_or(12);
        let concurrency = std::env::var("CLASH_RS_HEALTHCHECK_CONCURRENCY")
            .ok()
            .and_then(|s| s.parse().ok())
            .filter(|v: &usize| *v > 0)
            .unwrap_or(8);
        Self {
            unified_delay: Arc::new(AtomicBool::new(unified_delay)),
            dns_resolver,
            default_interface,
            proxy_state: Default::default(),
            fw_mark,
            check_round: Arc::new(AtomicU64::new(0)),
            backoff_rounds,
            check_semaphore: Arc::new(Semaphore::new(concurrency)),
            shutdown: CancellationToken::new(),
            url_tests: Default::default(),
            finished_url_tests: Default::default(),
        }
    }

    /// Parent token of the background tasks (health checks, provider
    /// refreshes, group persistence) built for this configuration.
    pub fn shutdown_token(&self) -> &CancellationToken {
        &self.shutdown
    }

    /// Stop the background tasks built for this configuration. Called when a
    /// reload replaces it, since reference cycles between handlers, providers
    /// and the outbound registry can keep the old ones from being dropped.
    pub fn stop(&self) {
        self.shutdown.cancel();
    }

    /// Handy wrapper of `url_test` that checks multiple proxies
    /// Implements fixed-interval backoff for consistently-failing proxies
    /// to minimize the impact of dead nodes while still detecting revival.
    ///
    /// `force` controls whether backoff is applied:
    /// - `false` (automatic health checks): proxies with 3+ consecutive
    ///   failures are tested only once every `backoff_rounds` rounds, so dead
    ///   nodes don't waste CPU/bandwidth on a 78 BogoMIPS router.
    /// - `true` (manual user-triggered latency test): backoff is bypassed and
    ///   every node is tested, because the user explicitly asked for a fresh
    ///   result (e.g. after restarting a server, or to verify the backoff list
    ///   is still accurate).
    pub async fn check(
        &self,
        outbounds: &Vec<AnyOutboundHandler>,
        url: &str,
        timeout: Option<Duration>,
        force: bool,
    ) -> Vec<std::io::Result<(Duration, Duration)>> {
        self.check_with_max_age(outbounds, url, timeout, force, Duration::ZERO)
            .await
    }

    /// Like [`Self::check`], but reuses a test of the same proxy and URL
    /// that finished within `max_age`.
    #[instrument(skip(self, outbounds))]
    pub async fn check_with_max_age(
        &self,
        outbounds: &Vec<AnyOutboundHandler>,
        url: &str,
        timeout: Option<Duration>,
        force: bool,
        max_age: Duration,
    ) -> Vec<std::io::Result<(Duration, Duration)>> {
        let round = self
            .check_round
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            + 1;

        // Determine which proxies to test vs skip (exponential backoff)
        let mut to_test = Vec::with_capacity(outbounds.len());
        let mut skip_results: HashMap<
            String,
            std::io::Result<(Duration, Duration)>,
        > = HashMap::new();

        {
            let now = tokio::time::Instant::now();
            let mut state = self.proxy_state.write().await;
            for outbound in outbounds {
                let name = outbound.name();
                let entry = state.entry(name.to_owned()).or_default();
                let cf = entry.consecutive_failures;
                if !force && cf >= 3 {
                    // Fixed-interval backoff: a consistently-failing proxy is
                    // re-tested once every `backoff_rounds` automatic checks
                    // that include it (default 12 = ~60min at 5min/round,
                    // configurable via CLASH_RS_BACKOFF_ROUNDS). Rounds are
                    // counted per proxy, so other groups' checks don't
                    // shorten the backoff. On success the proxy is
                    // reactivated (consecutive_failures reset to 0).
                    // Groups sharing a proxy count one round per `max_age`.
                    let backoff = self.backoff_rounds;
                    let same_round = entry
                        .last_round_at
                        .is_some_and(|t| now.saturating_duration_since(t) < max_age);
                    let elapsed = if same_round {
                        entry.rounds_since_test
                    } else {
                        entry.rounds_since_test.saturating_add(1)
                    };
                    if elapsed < backoff {
                        if !same_round {
                            entry.rounds_since_test = elapsed;
                            entry.last_round_at = Some(now);
                        }
                        skip_results.insert(
                            name.to_owned(),
                            Err(new_io_error(format!(
                                "healthcheck skipped (backoff: {} consecutive \
                                 failures, next test in {} round(s))",
                                cf,
                                backoff - elapsed
                            ))),
                        );
                        continue;
                    }
                }
                entry.rounds_since_test = 0;
                entry.last_round_at = Some(now);
                entry.last_test_round = round;
                to_test.push(outbound.clone());
            }
        }

        let mut futs = vec![];
        // Limit concurrency to avoid burst resource consumption on low-RAM
        // routers. Configurable via CLASH_RS_HEALTHCHECK_CONCURRENCY
        // env var (default 8).
        for outbound in to_test {
            let outbound = outbound.clone();
            let url = url.to_owned();
            let manager = self.clone();
            futs.push(async move {
                let proxy_name = outbound.name().to_owned();
                let result = manager
                    .shared_url_test(outbound, &url, timeout, max_age, Some(!force))
                    .await;
                let result = into_io_result(result).inspect_err(|e| {
                    warn!("healthcheck {} -> {} failed: {}", proxy_name, url, e)
                });
                (proxy_name, result)
            });
        }

        let futs: FuturesUnordered<_> = futs.into_iter().collect();
        let r: Vec<_> = futs.collect().await;

        let mut tested_results: HashMap<
            String,
            std::io::Result<(Duration, Duration)>,
        > = r.into_iter().collect();

        // Merge results in original outbound order, including skipped proxies
        let mut results = vec![];
        for outbound in outbounds {
            let name = outbound.name();
            if let Some(r) = skip_results.remove(name) {
                results.push(r);
            } else {
                results.push(tested_results.remove(name).unwrap_or_else(|| {
                    Err(new_io_error("healthcheck result missing".to_string()))
                }));
            }
        }
        results
    }

    pub fn check_round(&self) -> u64 {
        self.check_round.load(std::sync::atomic::Ordering::Relaxed)
    }

    pub async fn last_test_round_for<'a>(
        &self,
        names: impl IntoIterator<Item = &'a str>,
    ) -> u64 {
        let state = self.proxy_state.read().await;
        names
            .into_iter()
            .filter_map(|name| state.get(name).map(|s| s.last_test_round))
            .max()
            .unwrap_or(0)
    }

    pub async fn alive(&self, name: &str) -> bool {
        self.proxy_state
            .read()
            .await
            .get(name)
            .map(|x| x.alive.load(Ordering::Relaxed))
            .unwrap_or(true) // if not found, assume it's alive
    }

    pub(crate) async fn alive_and_last_delay(
        &self,
        name: &str,
    ) -> (bool, Option<Duration>) {
        self.proxy_state
            .read()
            .await
            .get(name)
            .map_or((true, None), |state| {
                (
                    state.alive.load(Ordering::Relaxed),
                    state.delay_history.back().map(|history| history.delay),
                )
            })
    }

    /// [`Self::alive_and_last_delay`] for each name, under one lock.
    pub(crate) async fn alive_and_last_delays<'a>(
        &self,
        names: impl IntoIterator<Item = &'a str>,
    ) -> Vec<(bool, Option<Duration>)> {
        let state = self.proxy_state.read().await;
        names
            .into_iter()
            .map(|name| {
                state.get(name).map_or((true, None), |state| {
                    (
                        state.alive.load(Ordering::Relaxed),
                        state.delay_history.back().map(|history| history.delay),
                    )
                })
            })
            .collect()
    }

    /// [`Self::alive`], [`Self::last_delay`], packet loss and RTT in one
    /// lookup.
    pub(crate) async fn health_metrics(&self, name: &str) -> HealthMetrics {
        let state = self.proxy_state.read().await;
        let Some(state) = state.get(name) else {
            return HealthMetrics {
                alive: true,
                ..Default::default()
            };
        };
        let alive = state.alive.load(Ordering::Relaxed);
        HealthMetrics {
            alive,
            last_delay: state
                .delay_history
                .back()
                .map(|history| history.delay)
                .filter(|_| alive),
            packet_loss: packet_loss(&state.delay_history),
            rtt: rtt(&state.delay_history),
        }
    }

    /// Liveness and delay history read together, so a check finishing in
    /// between cannot pair a stale `alive` with fresh history.
    pub async fn alive_and_history(&self, name: &str) -> (bool, Vec<DelayHistory>) {
        self.proxy_state.read().await.get(name).map_or_else(
            || (true, Vec::new()),
            |state| {
                (
                    state.alive.load(Ordering::Relaxed),
                    state.delay_history.iter().cloned().collect(),
                )
            },
        )
    }

    pub async fn report_alive(
        &self,
        name: &str,
        alive: bool,
        history: Option<DelayHistory>,
    ) {
        let mut state = self.proxy_state.write().await;
        let entry = state.entry(name.to_owned()).or_default();
        entry.alive.store(alive, Ordering::Relaxed);
        // Reset consecutive failures on success
        if alive {
            entry.consecutive_failures = 0;
        }
        if let Some(ins) = history {
            entry.delay_history.push_back(ins);
            if entry.delay_history.len() > 10 {
                entry.delay_history.pop_front();
            }
        }
    }

    #[cfg(test)]
    pub(crate) async fn report_delay(
        &self,
        name: &str,
        alive: bool,
        delay: Duration,
    ) {
        self.report_alive(
            name,
            alive,
            Some(DelayHistory {
                time: Utc::now(),
                delay,
            }),
        )
        .await;
    }

    pub async fn delay_history(&self, name: &str) -> Vec<DelayHistory> {
        self.proxy_state
            .read()
            .await
            .get(name)
            .map(|x| x.delay_history.clone())
            .unwrap_or_default()
            .into()
    }

    pub async fn last_delay(&self, name: &str) -> Option<Duration> {
        let (alive, delay) = self.alive_and_last_delay(name).await;
        if alive { delay } else { None }
    }

    /// returns (actual_http_round_trip_time,
    /// overall_round_trip_time_including_tls_handshake)
    pub async fn url_test(
        &self,
        outbound: AnyOutboundHandler,
        url: &str,
        timeout: Option<Duration>,
    ) -> std::io::Result<(Duration, Duration)> {
        into_io_result(
            self.shared_url_test(outbound, url, timeout, Duration::ZERO, None)
                .await,
        )
    }

    /// Joins a test of the same handler, URL and timeout that is running, or
    /// reuses one that finished within `max_age`. `health_check` is set for
    /// `check`: the test then takes a `check_semaphore` permit, and its
    /// failure counts toward backoff when the value is `true`.
    async fn shared_url_test(
        &self,
        outbound: AnyOutboundHandler,
        url: &str,
        timeout: Option<Duration>,
        max_age: Duration,
        health_check: Option<bool>,
    ) -> UrlTestResult {
        let timeout = timeout.unwrap_or(Duration::from_secs(5));
        let key = (
            Arc::as_ptr(&outbound) as *const () as usize,
            outbound.name().to_owned(),
            url.to_owned(),
            timeout,
        );
        if let Some((at, result)) = self
            .finished_url_tests
            .lock()
            .expect("finished_url_tests poisoned")
            .get(&key)
            && at.elapsed() < max_age
        {
            return result.clone();
        }
        self.url_tests
            .work(key.clone(), || async move {
                let _permit = match health_check {
                    Some(_) => Some(
                        self.check_semaphore
                            .acquire()
                            .await
                            .expect("semaphore closed"),
                    ),
                    None => None,
                };
                let result = self
                    .run_url_test(outbound, &key.2, key.3)
                    .await
                    .map_err(|e| (e.kind(), e.to_string()));
                if result.is_err() && health_check == Some(true) {
                    let mut state = self.proxy_state.write().await;
                    let entry = state.entry(key.1.clone()).or_default();
                    entry.consecutive_failures =
                        entry.consecutive_failures.saturating_add(1);
                }
                let mut finished = self
                    .finished_url_tests
                    .lock()
                    .expect("finished_url_tests poisoned");
                finished.retain(|_, (at, _)| at.elapsed() < URL_TEST_RETENTION);
                finished.insert(key, (std::time::Instant::now(), result.clone()));
                result
            })
            .await
    }

    #[instrument(skip(self, outbound))]
    async fn run_url_test(
        &self,
        outbound: AnyOutboundHandler,
        url: &str,
        timeout: Duration,
    ) -> std::io::Result<(Duration, Duration)> {
        trace!("started");
        let name = outbound.name().to_owned();
        let name_clone = name.clone();

        let dns_resolver = self.dns_resolver.clone();
        let tester = async move {
            let name = name_clone;

            let uri = url
                .parse::<http::Uri>()
                .map_err(|e| new_io_error(format!("invalid url: {url}: {e}")))?;

            let authority = uri.authority().ok_or_else(|| {
                new_io_error(format!("invalid url: {url}: no host found"))
            })?;
            let host = authority.host().to_owned();
            let port = uri.port_u16().unwrap_or(match uri.scheme_str() {
                None => 80,
                Some(s) => match s {
                    "http" => 80,
                    "https" => 443,
                    _ => {
                        return Err(new_io_error(format!(
                            "invalid url: {url}: unsupported scheme {s}"
                        )));
                    }
                },
            });

            let sess = Session {
                destination: (host.to_owned(), port)
                    .try_into()
                    .expect("must be valid destination"),
                iface: self.default_interface.read().await.clone(),
                so_mark: self.fw_mark,
                ..Default::default()
            };

            let (stream, connect_delay) = tokio::time::timeout(
                timeout,
                TimedFuture::new(
                    outbound.connect_stream(&sess, dns_resolver.clone()),
                ),
            )
            .await
            .context("URL test timeout")
            .into_io()?;

            let stream = match stream {
                Ok(s) => s,
                Err(e) => {
                    if matches!(outbound.proto(), OutboundType::Anytls) {
                        let tcp_ms = connect_delay.as_millis();
                        debug!(
                            "AnyTLS {} handshake failed ({e}, {tcp_ms}ms TCP)",
                            name
                        );
                    }
                    return Err(e);
                }
            };

            let unified = self.unified_delay.load(Ordering::Relaxed);
            let request = || {
                let target = uri.path_and_query().map_or("/", |p| p.as_str());
                let builder = if unified {
                    Request::head(target)
                } else {
                    Request::get(target)
                };
                builder
                    .header(hyper::header::HOST, authority.as_str())
                    .header(
                        hyper::header::CONNECTION,
                        if unified { "keep-alive" } else { "close" },
                    )
                    .version(hyper::Version::HTTP_11)
                    .body(Empty::<Bytes>::new())
                    .map_err(new_io_error)
            };

            let mut tls_handshake_delay = None;
            let mut sender = match uri.scheme() {
                Some(scheme) if scheme == &http::uri::Scheme::HTTP => {
                    let io = TokioIo::new(stream);
                    let (sender, conn) = tokio::time::timeout(
                        timeout,
                        hyper::client::conn::http1::handshake(io),
                    )
                    .await
                    .map_err(|_| new_io_error("HTTP handshake timed out"))?
                    .map_err(|e| {
                        new_io_error(format!("failed to handshake: {e}"))
                    })?;

                    tokio::task::spawn(async move {
                        if let Err(err) = conn.await {
                            warn!("HTTP connection error: {}", err);
                        }
                    });

                    sender
                }
                Some(scheme) if scheme == &http::uri::Scheme::HTTPS => {
                    let mut tls_config = rustls::ClientConfig::builder()
                        .with_root_certificates(GLOBAL_ROOT_STORE.clone())
                        .with_no_client_auth();

                    if std::env::var("SSLKEYLOGFILE").is_ok() {
                        debug!("Enabling TLS key logging");
                        tls_config.key_log = Arc::new(rustls::KeyLogFile::new());
                    }

                    let connector =
                        tokio_rustls::TlsConnector::from(Arc::new(tls_config));

                    let (stream, delay) = tokio::time::timeout(
                        timeout,
                        TimedFuture::new(connector.connect(
                            host.try_into().map_err(new_io_error)?,
                            stream,
                        )),
                    )
                    .await?;

                    let stream = stream?;

                    let io = TokioIo::new(stream);

                    let (sender, conn) = tokio::time::timeout(
                        timeout,
                        hyper::client::conn::http1::handshake(io),
                    )
                    .await
                    .map_err(|_| new_io_error("HTTPS handshake timed out"))?
                    .map_err(|e| {
                        new_io_error(format!("failed to handshake: {e}"))
                    })?;

                    tokio::task::spawn(async move {
                        if let Err(err) = conn.await {
                            warn!("HTTP connection error: {}", err);
                        }
                    });

                    tls_handshake_delay = Some(delay);

                    sender
                }
                _ => {
                    return Err(new_io_error(format!(
                        "invalid url: {url}: unsupported scheme"
                    )));
                }
            };

            let deadline = tokio::time::Instant::now() + timeout;
            let (first, first_delay) = tokio::time::timeout_at(
                deadline,
                TimedFuture::new(Box::pin(sender.send_request(request()?))),
            )
            .await
            .map_err(|_| new_io_error(format!("timeout for {url}")))?;
            let first = first.map_err(|e| {
                new_io_error(format!("urltest for proxy {name} failed: {e}"))
            })?;
            trace!(status = ?first.status(), delay = ?first_delay, "URL test succeeded");
            drop(first);
            let mut delay = first_delay;
            if unified {
                // If the server closes after the first response, its successful
                // measurement still counts.
                let request_for_second = request()?;
                let second = async {
                    sender.ready().await?;
                    let (reply, duration) = TimedFuture::new(Box::pin(
                        sender.send_request(request_for_second),
                    ))
                    .await;
                    reply?;
                    Ok::<_, hyper::Error>(duration)
                };
                if let Ok(Ok(second_delay)) =
                    tokio::time::timeout_at(deadline, second).await
                {
                    delay = second_delay;
                }
            }
            // Clash API clients reserve a zero delay for a failed probe.
            let minimum = Duration::from_millis(1);
            Ok((
                delay.max(minimum),
                (connect_delay + tls_handshake_delay.unwrap_or_default() + delay)
                    .max(minimum),
            ))
        };

        let result = tester.await;

        self.report_alive(
            &name,
            result.is_ok(),
            Some(DelayHistory {
                time: Utc::now(),
                delay: result
                    .as_ref()
                    .map(|(actual, _)| *actual)
                    .unwrap_or_default(),
            }),
        )
        .await;

        result
    }

    /// Scoring weights for the kind of traffic the protocol and port suggest.
    pub fn get_site_tuning(&self, sess: &Session) -> SiteTuning {
        let is_udp = matches!(sess.network, crate::session::Network::Udp);
        let port = sess.destination.port();

        if is_udp {
            // UDP: games, VoIP, real-time - prioritize low latency
            SiteTuning {
                delay_weight: Some(0.3),
                packet_loss_weight: Some(3000.0),
                rtt_weight: Some(0.3),
                alive_penalty: Some(15000.0),
            }
        } else if port == 80 || port == 443 {
            // HTTP/HTTPS: balance latency and stability
            SiteTuning {
                delay_weight: Some(0.7),
                packet_loss_weight: Some(2000.0),
                rtt_weight: Some(0.7),
                alive_penalty: Some(8000.0),
            }
        } else if matches!(port, 21 | 22 | 115 | 989 | 990) {
            // FTP/SFTP: prioritize stability for file transfers
            SiteTuning {
                delay_weight: Some(1.2),
                packet_loss_weight: Some(1000.0),
                rtt_weight: Some(1.2),
                alive_penalty: Some(5000.0),
            }
        } else {
            // Default balanced tuning
            SiteTuning::default()
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::{
        app::{
            dispatcher::InstrumentedStreamWrapper, dns::MockClashResolver,
            remote_content_manager,
        },
        config::internal::proxy::PROXY_DIRECT,
        proxy::{direct, mocks::MockDummyOutboundHandler},
        tests::initialize,
    };
    use futures::TryFutureExt;
    use httpmock::{Method::GET, MockServer};
    use std::{net::Ipv4Addr, sync::Arc, time::Duration};

    #[tokio::test]
    async fn test_proxy_manager_alive() {
        initialize();

        let server = MockServer::start();
        server.mock(|when, then| {
            when.method(GET).path("/generate_204");
            then.status(204);
        });
        let url = server.url("/generate_204");
        let warm = server.mock(|when, then| {
            when.method(httpmock::Method::HEAD).path("/warm");
            then.status(204);
        });

        let mut mock_resolver = MockClashResolver::new();
        mock_resolver
            .expect_resolve()
            .returning(|_, _| Ok(Some(std::net::IpAddr::V4(Ipv4Addr::LOCALHOST))));
        mock_resolver.expect_ipv6().return_const(false);

        let manager =
            remote_content_manager::ProxyManager::new(Arc::new(mock_resolver), None);

        let mock_handler = Arc::new(direct::Handler::new(PROXY_DIRECT));

        manager
            .unified_delay
            .store(true, std::sync::atomic::Ordering::Relaxed);
        let (delay, _) = manager
            .url_test(mock_handler.clone(), &server.url("/warm"), None)
            .await
            .unwrap();
        assert!(delay >= Duration::from_millis(1));
        warm.assert_calls(2);
        manager
            .unified_delay
            .store(false, std::sync::atomic::Ordering::Relaxed);

        manager
            .url_test(mock_handler.clone(), &url, None)
            .await
            .expect("test failed");

        assert!(manager.alive(PROXY_DIRECT).await);
        assert!(
            manager
                .last_delay(PROXY_DIRECT)
                .await
                .is_some_and(|x| x.as_nanos() > 0)
        );
        assert!(!manager.delay_history(PROXY_DIRECT).await.is_empty());

        manager.report_alive(PROXY_DIRECT, false, None).await;
        assert!(!manager.alive(PROXY_DIRECT).await);

        for _ in 0..10 {
            manager
                .url_test(mock_handler.clone(), &url, None)
                .await
                .expect("test failed");
        }

        assert!(manager.alive(PROXY_DIRECT).await);
        assert!(
            manager
                .last_delay(PROXY_DIRECT)
                .await
                .is_some_and(|x| x.as_nanos() > 0)
        );
        assert_eq!(manager.delay_history(PROXY_DIRECT).await.len(), 10);
    }

    #[tokio::test]
    async fn test_proxy_manager_timeout() {
        initialize();

        let mut mock_resolver = MockClashResolver::new();
        mock_resolver.expect_resolve().returning(|_, _| {
            Ok(Some(std::net::IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))))
        });

        let manager =
            remote_content_manager::ProxyManager::new(Arc::new(mock_resolver), None);

        let mut mock_handler = MockDummyOutboundHandler::new();
        mock_handler
            .expect_name()
            .return_const(PROXY_DIRECT.to_owned());
        mock_handler
            .expect_proto()
            .return_const(crate::proxy::OutboundType::Direct);
        mock_handler.expect_connect_stream().returning(|_, _| {
            Ok(Box::new(InstrumentedStreamWrapper::new(
                tokio_test::io::Builder::new()
                    .wait(Duration::from_secs(10))
                    .build(),
            )))
        });

        let mock_handler = Arc::new(mock_handler);

        let result = manager
            .url_test(
                mock_handler.clone(),
                "http://www.gstatic.com/generate_204",
                Some(Duration::from_secs(3)),
            )
            .map_err(|x| assert!(x.to_string().contains("timeout")))
            .await;

        assert!(result.is_err());
        assert!(!manager.alive(PROXY_DIRECT).await);
        assert_eq!(manager.last_delay(PROXY_DIRECT).await, None);
        assert_eq!(manager.delay_history(PROXY_DIRECT).await.len(), 1);
    }

    /// Backoff for a dead proxy is counted in checks that include it, not in
    /// checks of any group.
    #[tokio::test]
    async fn backoff_is_not_shortened_by_other_groups() {
        use crate::proxy::{
            AnyOutboundHandler,
            utils::test_utils::noop::{NoopOutboundHandler, NoopResolver},
        };

        let manager =
            remote_content_manager::ProxyManager::new(Arc::new(NoopResolver), None);
        let backoff = manager.backoff_rounds;
        let dead: Vec<AnyOutboundHandler> = vec![Arc::new(NoopOutboundHandler {
            name: "dead".into(),
        })];
        let other: Vec<AnyOutboundHandler> = vec![Arc::new(NoopOutboundHandler {
            name: "other".into(),
        })];
        let url = "http://www.gstatic.com/generate_204";
        let skipped = |r: &std::io::Result<_>| {
            r.as_ref().is_err_and(|e| e.to_string().contains("backoff"))
        };

        // Three failures put "dead" into backoff.
        for _ in 0..3 {
            let r = manager.check(&dead, url, None, false).await;
            assert!(!skipped(&r[0]));
        }
        // Another group's checks must not advance the backoff of "dead".
        for _ in 0..backoff * 2 {
            manager.check(&other, url, None, false).await;
        }
        for _ in 1..backoff {
            let r = manager.check(&dead, url, None, false).await;
            assert!(skipped(&r[0]), "dead proxy should still be in backoff");
        }
        // The `backoff_rounds`-th check that includes it tests it again.
        let r = manager.check(&dead, url, None, false).await;
        assert!(!skipped(&r[0]));
    }

    /// A proxy in several groups backs off for as many rounds as a proxy in
    /// one group: checks within `max_age` of each other are one round.
    #[tokio::test(start_paused = true)]
    async fn backoff_counts_one_round_for_groups_sharing_a_proxy() {
        use crate::proxy::{
            AnyOutboundHandler,
            utils::test_utils::noop::{NoopOutboundHandler, NoopResolver},
        };

        let manager =
            remote_content_manager::ProxyManager::new(Arc::new(NoopResolver), None);
        let backoff = manager.backoff_rounds;
        let dead: Vec<AnyOutboundHandler> = vec![Arc::new(NoopOutboundHandler {
            name: "dead".into(),
        })];
        let url = "http://www.gstatic.com/generate_204";
        let max_age = Duration::from_secs(60);
        let skipped = |r: &std::io::Result<_>| {
            r.as_ref().is_err_and(|e| e.to_string().contains("backoff"))
        };

        for _ in 0..3 {
            manager.check(&dead, url, None, false).await;
        }
        for _ in 1..backoff {
            tokio::time::advance(max_age * 2).await;
            // Two groups containing "dead" tick in the same round.
            for _ in 0..2 {
                let r = manager
                    .check_with_max_age(&dead, url, None, false, max_age)
                    .await;
                assert!(skipped(&r[0]), "dead proxy should still be in backoff");
            }
        }
        tokio::time::advance(max_age * 2).await;
        let r = manager
            .check_with_max_age(&dead, url, None, false, max_age)
            .await;
        assert!(!skipped(&r[0]));
    }

    #[tokio::test]
    async fn batched_health_lookups_match_single_ones() {
        use crate::proxy::utils::test_utils::noop::NoopResolver;

        let manager =
            remote_content_manager::ProxyManager::new(Arc::new(NoopResolver), None);
        manager
            .report_delay("up", true, Duration::from_millis(100))
            .await;
        manager
            .report_delay("down", true, Duration::from_millis(50))
            .await;
        manager.report_delay("down", false, Duration::ZERO).await;
        let names = ["up", "down", "unknown"];
        let batch = manager.alive_and_last_delays(names).await;
        for (name, pair) in names.into_iter().zip(batch) {
            assert_eq!(manager.alive_and_last_delay(name).await, pair);
            let m = manager.health_metrics(name).await;
            assert_eq!(m.alive, manager.alive(name).await);
            assert_eq!(m.last_delay, manager.last_delay(name).await);
        }
    }

    #[tokio::test]
    async fn rtt_excludes_failed_tests() {
        use crate::proxy::utils::test_utils::noop::NoopResolver;

        let manager =
            remote_content_manager::ProxyManager::new(Arc::new(NoopResolver), None);
        manager
            .report_delay("p", true, Duration::from_millis(100))
            .await;
        manager.report_delay("p", false, Duration::ZERO).await;
        manager
            .report_delay("p", true, Duration::from_millis(300))
            .await;
        let metrics = manager.health_metrics("p").await;
        assert_eq!(metrics.rtt, Some(200.0));
        assert_eq!(metrics.packet_loss, Some(1.0 / 3.0));

        manager.report_delay("q", false, Duration::ZERO).await;
        assert_eq!(manager.health_metrics("q").await.rtt, None);
    }

    #[tokio::test]
    async fn concurrent_url_tests_share_one_request() {
        initialize();

        let server = MockServer::start();
        let mock = server.mock(|when, then| {
            when.method(GET).path("/generate_204");
            then.status(204).delay(Duration::from_millis(300));
        });
        let url = server.url("/generate_204");

        let mut mock_resolver = MockClashResolver::new();
        mock_resolver
            .expect_resolve()
            .returning(|_, _| Ok(Some(std::net::IpAddr::V4(Ipv4Addr::LOCALHOST))));
        mock_resolver.expect_ipv6().return_const(false);
        let manager =
            remote_content_manager::ProxyManager::new(Arc::new(mock_resolver), None);
        let handler: crate::proxy::AnyOutboundHandler =
            Arc::new(direct::Handler::new(PROXY_DIRECT));

        let results = futures::future::join_all(
            (0..5).map(|_| manager.url_test(handler.clone(), &url, None)),
        )
        .await;
        assert!(results.iter().all(|r| r.is_ok()));
        mock.assert_calls(1);
        assert_eq!(manager.delay_history(PROXY_DIRECT).await.len(), 1);

        // A finished test is reused only by checks that accept its age.
        let proxies = vec![handler];
        manager
            .check_with_max_age(&proxies, &url, None, false, Duration::from_secs(60))
            .await;
        mock.assert_calls(1);
        manager.check(&proxies, &url, None, false).await;
        mock.assert_calls(2);

        // Queued checks join the running test instead of each holding a permit.
        let mut manager = manager;
        manager.check_semaphore = Arc::new(tokio::sync::Semaphore::new(1));
        tokio::join!(
            manager.check(&proxies, &url, None, false),
            manager.check(&proxies, &url, None, false),
        );
        mock.assert_calls(3);

        // A replacement handler with the same name gets its own test.
        let replacement: crate::proxy::AnyOutboundHandler =
            Arc::new(direct::Handler::new(PROXY_DIRECT));
        let (a, b) = tokio::join!(
            manager.url_test(proxies[0].clone(), &url, None),
            manager.url_test(replacement, &url, None),
        );
        assert!(a.is_ok() && b.is_ok());
        mock.assert_calls(5);
    }

    #[tokio::test]
    async fn overlapping_checks_count_one_failure() {
        use crate::proxy::{
            AnyOutboundHandler, utils::test_utils::noop::NoopResolver,
        };

        let manager =
            remote_content_manager::ProxyManager::new(Arc::new(NoopResolver), None);
        let mut handler = MockDummyOutboundHandler::new();
        handler.expect_name().return_const("dead".to_owned());
        handler
            .expect_proto()
            .return_const(crate::proxy::OutboundType::Direct);
        handler.expect_connect_stream().returning(|_, _| {
            Ok(Box::new(InstrumentedStreamWrapper::new(
                tokio_test::io::Builder::new()
                    .wait(Duration::from_secs(10))
                    .build(),
            )))
        });
        let dead: Vec<AnyOutboundHandler> = vec![Arc::new(handler)];
        let url = "http://www.gstatic.com/generate_204";
        let timeout = Some(Duration::from_millis(200));

        let (a, b) = tokio::join!(
            manager.check(&dead, url, timeout, false),
            manager.check(&dead, url, timeout, false),
        );
        assert!(a[0].is_err() && b[0].is_err());
        let state = manager.proxy_state.read().await;
        assert_eq!(state["dead"].consecutive_failures, 1);
    }
}
