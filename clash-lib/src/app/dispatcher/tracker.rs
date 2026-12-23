use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

use tokio::sync::oneshot::{Receiver, channel};
use tracing::debug;

use crate::{
    app::router::RuleMatcher,
    session::{ConnectStageName, ConnectStageOutcome, ProxyRef, Session},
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
        chain: Vec<ProxyRef>,
        manager: Arc<Manager>,
        sess: Session,
        rule: Option<&dyn RuleMatcher>,
    ) -> (Self, Receiver<()>) {
        let (close, closed) = channel();
        let info = Arc::new(TrackerInfo {
            uuid: uuid::Uuid::new_v4(),
            session_holder: sess,
            start_time: chrono::Utc::now(),
            rule: rule.map(|x| x.type_name().to_owned()).unwrap_or_default(),
            rule_payload: rule.map(|x| x.payload()).unwrap_or_default(),
            proxy_chain: chain.iter().map(|p| p.name.clone()).collect(),
            quality_proxies: chain,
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
            self.response_received();
        }
        self.info.account_download(&self.manager, n);
    }

    /// A reply arrived, even one with no payload such as an empty datagram.
    pub(crate) fn response_received(&self) {
        if self.first_response_recorded.load(Ordering::Relaxed)
            || self.first_response_recorded.swap(true, Ordering::AcqRel)
        {
            return;
        }
        if let Some(offset_ms) = self
            .info
            .session_holder
            .connect_diagnostics
            .record_event_once(
                ConnectStageName::FirstResponseReceived,
                ConnectStageOutcome::Success,
                None,
            )
        {
            self.manager.proxy_quality().record_first_response(
                self.info.session_holder.quality_run,
                &self.info.quality_proxies,
                self.info.uuid,
                offset_ms,
            );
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proxy::{Connected, OutboundType};

    fn credited(chain: Vec<ProxyRef>, sess: Session) -> Arc<Manager> {
        let manager = Manager::new();
        drop(Tracker::new(chain, manager.clone(), sess, None));
        manager
    }

    fn successes(manager: &Manager, proxy: &ProxyRef) -> Option<u64> {
        manager
            .proxy_quality()
            .history(proxy.id)
            .map(|h| h.proxy.successes)
    }

    #[tokio::test]
    async fn a_relay_through_same_named_hops_credits_each_provider() {
        let hk = |provider| {
            ProxyRef::new("hk", Some(provider), OutboundType::Shadowsocks)
        };
        let relay = ProxyRef::new("relay", None, OutboundType::Relay);
        let chain = Connected::via((), hk("b"), Connected::new((), hk("a")).chain)
            .through(relay.clone())
            .chain;
        let manager = credited(chain, Session::default());
        for proxy in [hk("a"), hk("b"), relay] {
            assert_eq!(successes(&manager, &proxy), Some(1), "{proxy:?}");
        }
    }

    #[tokio::test]
    async fn a_relay_and_its_same_named_hop_are_credited_apart() {
        let hop = ProxyRef::new("x", Some("p"), OutboundType::Shadowsocks);
        let last = ProxyRef::new("y", None, OutboundType::Trojan);
        let relay = ProxyRef::new("x", None, OutboundType::Relay);
        let chain =
            Connected::via((), last.clone(), Connected::new((), hop.clone()).chain)
                .through(relay.clone())
                .chain;
        let manager = credited(chain, Session::default());
        assert_ne!(hop.id, relay.id);
        for proxy in [hop, last, relay] {
            assert_eq!(successes(&manager, &proxy), Some(1), "{proxy:?}");
        }
    }

    #[tokio::test]
    async fn a_failed_retry_of_the_same_name_is_not_credited() {
        let failed = ProxyRef::new("hk", Some("a"), OutboundType::Shadowsocks);
        let connected = ProxyRef::new("hk", Some("b"), OutboundType::Shadowsocks);
        let sess = Session::default();
        sess.attempted_proxies
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .extend([failed.clone(), connected.clone()]);
        let manager = credited(vec![connected.clone()], sess);
        assert_eq!(successes(&manager, &failed), None);
        assert_eq!(successes(&manager, &connected), Some(1));
    }
}
