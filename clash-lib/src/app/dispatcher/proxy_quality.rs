use std::{
    collections::{HashMap, VecDeque},
    sync::{Mutex, MutexGuard, PoisonError},
};

use chrono::{DateTime, Utc};
use serde::Serialize;

use crate::{proxy::OutboundType, session::ProxyRef};

/// Samples kept across all proxies, so memory stays bounded however many
/// proxies there are.
#[cfg(target_vendor = "apple")]
const SAMPLE_CAPACITY: usize = 2048;
#[cfg(not(target_vendor = "apple"))]
const SAMPLE_CAPACITY: usize = 16384;

/// The same proxy keeps its id across restarts and reloads.
pub fn proxy_id(provider: Option<&str>, name: &str) -> uuid::Uuid {
    let key = format!("{}\0{name}", provider.unwrap_or_default());
    uuid::Uuid::new_v5(&uuid::Uuid::NAMESPACE_OID, key.as_bytes())
}

#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct ProxyQuality {
    pub proxy_id: uuid::Uuid,
    pub name: String,
    pub provider: Option<String>,
    #[serde(rename = "type")]
    pub proto: OutboundType,
    pub is_group: bool,
    pub sample_count: u64,
    pub successes: u64,
    pub failures: u64,
    pub success_rate: f64,
    pub connect_samples: u64,
    pub connect_duration_ms_average: Option<f64>,
    pub first_response_samples: u64,
    pub first_response_ms_average: Option<f64>,
    pub last_success_at: Option<DateTime<Utc>>,
    pub last_failure_at: Option<DateTime<Utc>>,
    #[serde(skip)]
    connect_duration_ms_total: f64,
    #[serde(skip)]
    first_response_ms_total: f64,
}

impl ProxyQuality {
    fn new(proxy: &ProxyRef, proxy_id: uuid::Uuid) -> Self {
        Self {
            proxy_id,
            name: proxy.name.clone(),
            provider: proxy.provider.clone(),
            proto: proxy.proto,
            is_group: matches!(
                proxy.proto,
                OutboundType::UrlTest
                    | OutboundType::Selector
                    | OutboundType::Relay
                    | OutboundType::LoadBalance
                    | OutboundType::Smart
                    | OutboundType::Fallback
            ),
            sample_count: 0,
            successes: 0,
            failures: 0,
            success_rate: 0.0,
            connect_samples: 0,
            connect_duration_ms_average: None,
            first_response_samples: 0,
            first_response_ms_average: None,
            last_success_at: None,
            last_failure_at: None,
            connect_duration_ms_total: 0.0,
            first_response_ms_total: 0.0,
        }
    }

    fn summary(&self) -> Self {
        let mut stats = self.clone();
        stats.sample_count = stats.successes + stats.failures;
        if stats.sample_count > 0 {
            stats.success_rate = stats.successes as f64 / stats.sample_count as f64;
        }
        stats.connect_duration_ms_average = (stats.connect_samples > 0)
            .then(|| stats.connect_duration_ms_total / stats.connect_samples as f64);
        stats.first_response_ms_average =
            (stats.first_response_samples > 0).then(|| {
                stats.first_response_ms_total / stats.first_response_samples as f64
            });
        stats
    }
}

#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct ProxyQualitySample {
    #[serde(skip)]
    proxy_id: uuid::Uuid,
    /// The connection.
    pub id: uuid::Uuid,
    pub recorded_at: DateTime<Utc>,
    pub success: bool,
    pub connect_duration_ms: Option<f64>,
    pub first_response_ms: Option<f64>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProxyQualityReport {
    /// Changes when the statistics start over, on restart or reload.
    pub run_id: String,
    pub started_at: DateTime<Utc>,
    pub updated_at: Option<DateTime<Utc>>,
    pub sample_capacity: usize,
    pub proxies: Vec<ProxyQuality>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProxyQualityHistory {
    pub run_id: String,
    pub proxy: ProxyQuality,
    /// Oldest first. Older samples leave the shared ring first.
    pub samples: Vec<ProxyQualitySample>,
}

struct State {
    run_id: String,
    started_at: DateTime<Utc>,
    updated_at: Option<DateTime<Utc>>,
    proxies: HashMap<uuid::Uuid, ProxyQuality>,
    samples: VecDeque<ProxyQualitySample>,
}

impl State {
    fn record(
        &mut self,
        proxy: &ProxyRef,
        connection: uuid::Uuid,
        connect_ms: Option<f64>,
        success: bool,
    ) {
        let now = Utc::now();
        let id = proxy_id(proxy.provider.as_deref(), &proxy.name);
        let entry = self
            .proxies
            .entry(id)
            .or_insert_with(|| ProxyQuality::new(proxy, id));
        if success {
            entry.successes += 1;
            entry.last_success_at = Some(now);
        } else {
            entry.failures += 1;
            entry.last_failure_at = Some(now);
        }
        if let Some(duration) = connect_ms {
            entry.connect_samples += 1;
            entry.connect_duration_ms_total += duration;
        }
        if self.samples.len() >= SAMPLE_CAPACITY {
            self.samples.pop_front();
        }
        self.samples.push_back(ProxyQualitySample {
            proxy_id: id,
            id: connection,
            recorded_at: now,
            success,
            connect_duration_ms: connect_ms,
            first_response_ms: None,
        });
        self.updated_at = Some(now);
    }
}

/// Connect outcomes per proxy for the current run.
pub struct ProxyQualityStats(Mutex<State>);

impl Default for ProxyQualityStats {
    fn default() -> Self {
        Self(Mutex::new(State {
            run_id: String::new(),
            started_at: Utc::now(),
            updated_at: None,
            proxies: HashMap::new(),
            samples: VecDeque::new(),
        }))
    }
}

impl ProxyQualityStats {
    fn state(&self) -> MutexGuard<'_, State> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The current run, to pass back when recording.
    pub fn run_id(&self) -> String {
        self.state().run_id.clone()
    }

    /// Starts over when `run_id` is a new run.
    pub fn start_run(&self, run_id: &str) {
        let mut state = self.state();
        if state.run_id != run_id {
            *state = State {
                run_id: run_id.to_owned(),
                started_at: Utc::now(),
                updated_at: None,
                proxies: HashMap::new(),
                samples: VecDeque::new(),
            };
        }
    }

    /// Outcomes from an earlier run are dropped.
    pub fn record(
        &self,
        run_id: &str,
        proxies: &[ProxyRef],
        connection: uuid::Uuid,
        connect_ms: Option<f64>,
        success: bool,
    ) {
        let mut state = self.state();
        if state.run_id != run_id {
            return;
        }
        for proxy in proxies {
            state.record(proxy, connection, connect_ms, success);
        }
    }

    pub fn record_first_response(
        &self,
        run_id: &str,
        proxies: &[ProxyRef],
        connection: uuid::Uuid,
        duration_ms: f64,
    ) {
        let mut state = self.state();
        if state.run_id != run_id {
            return;
        }
        for proxy in proxies {
            let id = proxy_id(proxy.provider.as_deref(), &proxy.name);
            let Some(entry) = state.proxies.get_mut(&id) else {
                continue;
            };
            entry.first_response_samples += 1;
            entry.first_response_ms_total += duration_ms;
            if let Some(sample) = state
                .samples
                .iter_mut()
                .rev()
                .find(|s| s.id == connection && s.proxy_id == id)
            {
                sample.first_response_ms = Some(duration_ms);
            }
        }
    }

    pub fn report(&self) -> ProxyQualityReport {
        let state = self.state();
        ProxyQualityReport {
            run_id: state.run_id.clone(),
            started_at: state.started_at,
            updated_at: state.updated_at,
            sample_capacity: SAMPLE_CAPACITY,
            proxies: state.proxies.values().map(ProxyQuality::summary).collect(),
        }
    }

    pub fn history(&self, proxy_id: uuid::Uuid) -> Option<ProxyQualityHistory> {
        let state = self.state();
        let proxy = state.proxies.get(&proxy_id)?.summary();
        Some(ProxyQualityHistory {
            run_id: state.run_id.clone(),
            proxy,
            samples: state
                .samples
                .iter()
                .filter(|s| s.proxy_id == proxy_id)
                .cloned()
                .collect(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn proxy(name: &str, provider: Option<&str>) -> ProxyRef {
        ProxyRef {
            name: name.to_owned(),
            provider: provider.map(str::to_owned),
            proto: OutboundType::Shadowsocks,
        }
    }

    #[test]
    fn same_name_in_two_providers_is_two_proxies() {
        let stats = ProxyQualityStats::default();
        stats.start_run("run");
        let a = proxy("hk", Some("a"));
        let b = proxy("hk", Some("b"));
        let id = uuid::Uuid::new_v4();
        stats.record("run", std::slice::from_ref(&a), id, Some(10.0), true);
        stats.record("run", std::slice::from_ref(&b), id, None, false);
        let report = stats.report();
        assert_eq!(report.proxies.len(), 2);
        let a_id = proxy_id(Some("a"), "hk");
        assert_ne!(a_id, proxy_id(Some("b"), "hk"));
        assert_eq!(a_id, proxy_id(Some("a"), "hk"));
        let history = stats.history(a_id);
        assert_eq!(
            history.map(|h| (h.proxy.successes, h.samples.len())),
            Some((1, 1))
        );
    }

    #[test]
    fn samples_stay_within_capacity_and_old_runs_are_dropped() {
        let stats = ProxyQualityStats::default();
        stats.start_run("run");
        let p = proxy("p", None);
        for _ in 0..SAMPLE_CAPACITY + 10 {
            stats.record(
                "run",
                std::slice::from_ref(&p),
                uuid::Uuid::new_v4(),
                None,
                true,
            );
        }
        stats.record(
            "old",
            std::slice::from_ref(&p),
            uuid::Uuid::new_v4(),
            None,
            true,
        );
        let history = stats.history(proxy_id(None, "p"));
        assert_eq!(
            history.map(|h| (h.proxy.successes, h.samples.len())),
            Some((SAMPLE_CAPACITY as u64 + 10, SAMPLE_CAPACITY))
        );
        stats.start_run("next");
        assert!(stats.report().proxies.is_empty());
    }
}
