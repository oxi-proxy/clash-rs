use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

use tokio::sync::oneshot::{Receiver, channel};
use tracing::debug;

use crate::{
    app::router::RuleMatcher,
    session::{ConnectStageName, ConnectStageOutcome, Session},
};

use super::statistics_manager::{Manager, TrackerInfo};

/// Counts one connection's traffic and lists it in the manager until dropped.
pub struct Tracker {
    manager: Arc<Manager>,
    info: Arc<TrackerInfo>,
    terminal_recorded: AtomicBool,
    first_response_recorded: AtomicBool,
}

impl Tracker {
    /// The receiver resolves when the manager closes the connection.
    pub fn new(
        proxy_chain: Vec<String>,
        manager: Arc<Manager>,
        sess: Session,
        rule: Option<&dyn RuleMatcher>,
    ) -> (Self, Receiver<()>) {
        let (close, closed) = channel();
        let quality_run_id = manager.proxy_quality_run_id();
        let quality_proxies = sess
            .attempted_proxies()
            .into_iter()
            .filter(|proxy| proxy_chain.contains(&proxy.name))
            .collect();
        let info = Arc::new(TrackerInfo {
            uuid: uuid::Uuid::new_v4(),
            session_holder: sess,
            start_time: chrono::Utc::now(),
            rule: rule.map(|x| x.type_name().to_owned()).unwrap_or_default(),
            rule_payload: rule.map(|x| x.payload()).unwrap_or_default(),
            proxy_chain,
            quality_run_id,
            quality_proxies,
            ..Default::default()
        });
        manager.track(info.clone(), close);
        (
            Self {
                manager,
                info,
                terminal_recorded: AtomicBool::new(false),
                first_response_recorded: AtomicBool::new(false),
            },
            closed,
        )
    }

    #[cfg(test)]
    pub fn info(&self) -> &Arc<TrackerInfo> {
        &self.info
    }

    /// Bytes the outbound accepted.
    pub fn upload(&self, n: usize) {
        self.info.account_upload(&self.manager, n);
    }

    /// Bytes received from the outbound.
    pub fn download(&self, n: usize) {
        if n > 0 {
            self.record_first_response();
        }
        self.info.account_download(&self.manager, n);
    }

    pub(crate) fn record_first_response(&self) {
        if !self.first_response_recorded.swap(true, Ordering::AcqRel) {
            self.info
                .session_holder
                .connect_diagnostics
                .record_event_once(
                    ConnectStageName::FirstResponseReceived,
                    ConnectStageOutcome::Success,
                    None,
                );
            if let Some(stage) = self
                .info
                .session_holder
                .connect_diagnostics
                .snapshot()
                .iter()
                .find(|stage| stage.name == ConnectStageName::FirstResponseReceived)
            {
                self.manager.record_proxy_first_response(
                    &self.info.quality_proxies,
                    self.info.uuid,
                    stage.offset_ms,
                    &self.info.quality_run_id,
                );
            }
        }
    }

    pub(crate) fn record_terminal(
        &self,
        name: ConnectStageName,
        outcome: ConnectStageOutcome,
        error: Option<String>,
    ) {
        if !self.terminal_recorded.swap(true, Ordering::AcqRel) {
            self.info
                .session_holder
                .connect_diagnostics
                .record_event(name, outcome, error);
        }
    }
}

impl Drop for Tracker {
    fn drop(&mut self) {
        self.record_terminal(
            ConnectStageName::ConnectionClosed,
            ConnectStageOutcome::Closed,
            None,
        );
        debug!("untrack connection: {}", self.info.uuid);
        self.manager.untrack(self.info.uuid);
    }
}
