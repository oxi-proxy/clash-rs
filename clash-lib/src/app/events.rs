use std::{
    collections::{HashMap, VecDeque},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use chrono::{DateTime, Utc};
use serde::Serialize;
use serde_json::Value;
use tokio::sync::{broadcast, watch};

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CoreEvent {
    pub run_id: String,
    pub id: u64,
    pub timestamp: DateTime<Utc>,
    #[serde(rename = "type")]
    pub event_type: String,
    pub severity: EventSeverity,
    pub source: String,
    pub data: Value,
}

#[derive(Clone, Copy, Debug, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum EventSeverity {
    Info,
    Warning,
    Error,
}

#[derive(Clone)]
pub struct EventPublisher {
    tx: broadcast::Sender<CoreEvent>,
    run_id: Arc<String>,
    history: Arc<Mutex<EventHistory>>,
    history_capacity: usize,
    last_published: Arc<Mutex<HashMap<String, Instant>>>,
    revoked: watch::Sender<bool>,
}

#[derive(Clone)]
pub struct EventReader {
    run_id: Arc<String>,
    history: Arc<Mutex<EventHistory>>,
}

struct EventHistory {
    next_id: u64,
    events: VecDeque<CoreEvent>,
}

impl Default for EventPublisher {
    fn default() -> Self {
        Self::new(256)
    }
}

impl EventPublisher {
    pub fn new(capacity: usize) -> Self {
        let capacity = capacity.max(1);
        let (tx, _) = broadcast::channel(capacity);
        let (revoked, _) = watch::channel(false);
        Self {
            tx,
            run_id: Arc::new(uuid::Uuid::new_v4().to_string()),
            history: Arc::new(Mutex::new(EventHistory {
                next_id: 1,
                events: VecDeque::new(),
            })),
            history_capacity: capacity,
            last_published: Arc::new(Mutex::new(HashMap::new())),
            revoked,
        }
    }

    pub fn subscribe(&self) -> broadcast::Receiver<CoreEvent> {
        self.tx.subscribe()
    }

    pub fn reader(&self) -> EventReader {
        EventReader {
            run_id: self.run_id.clone(),
            history: self.history.clone(),
        }
    }

    pub fn subscribe_revocation(&self) -> watch::Receiver<bool> {
        self.revoked.subscribe()
    }

    pub fn revoke(&self) {
        self.revoked.send_replace(true);
    }

    pub fn clear_history(&self) {
        let mut history = self
            .history
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        history.events.clear();
        history.next_id = 1;
    }

    pub fn run_id(&self) -> &str {
        self.run_id.as_str()
    }

    pub fn publish(
        &self,
        event_type: impl Into<String>,
        severity: EventSeverity,
        source: impl Into<String>,
        data: Value,
    ) {
        let mut history = self
            .history
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let event = CoreEvent {
            run_id: self.run_id.to_string(),
            id: history.next_id,
            timestamp: Utc::now(),
            event_type: event_type.into(),
            severity,
            source: source.into(),
            data,
        };
        history.next_id = history.next_id.saturating_add(1);
        if history.events.len() == self.history_capacity {
            history.events.pop_front();
        }
        history.events.push_back(event.clone());
        let _ = self.tx.send(event);
    }

    pub fn publish_rate_limited(
        &self,
        key: impl Into<String>,
        interval: Duration,
        event_type: &'static str,
        severity: EventSeverity,
        source: &'static str,
        data: Value,
    ) {
        let now = Instant::now();
        let mut last_published = self
            .last_published
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let key = key.into();
        if last_published
            .get(&key)
            .is_some_and(|last| now.duration_since(*last) < interval)
        {
            return;
        }
        last_published.insert(key, now);
        drop(last_published);
        self.publish(event_type, severity, source, data);
    }
}

impl EventReader {
    pub fn replay_after(&self, id: u64) -> (Vec<CoreEvent>, Option<u64>) {
        let history = self
            .history
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        (
            history
                .events
                .iter()
                .filter(|event| event.id > id)
                .cloned()
                .collect(),
            history.events.front().map(|event| event.id),
        )
    }

    pub fn run_id(&self) -> &str {
        self.run_id.as_str()
    }
}
