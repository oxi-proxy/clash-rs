use crate::{
    app::{
        dns::ThreadSafeDNSResolver,
        remote_content_manager::providers::proxy_provider::ArcProxyProvider,
    },
    proxy::{
        AnyOutboundHandler, ConnectedDatagram, ConnectedStream, ConnectorType,
        DialWithConnector, OutboundHandler, OutboundType, ProxyError, ProxyList,
        utils::RemoteConnector,
    },
    session::{ProxyName, Session},
};
use async_trait::async_trait;
use serde::Serialize;
use std::{
    collections::HashSet,
    future::Future,
    io,
    sync::{Arc, Mutex, PoisonError, Weak},
};
use tracing::debug;

pub mod fallback;
pub mod loadbalance;
pub mod relay;
pub mod selector;
pub mod smart;
pub mod urltest;

/// What all groups have in common.
#[derive(Default)]
pub struct Group {
    pub name: ProxyName,
    pub icon: Option<String>,
    pub test_url: Option<String>,
    pub providers: Vec<ArcProxyProvider>,
    pub members: Mutex<Members>,
}

/// Which proxies of the providers belong to the group. Holds no proxy, so that
/// those a provider drops can go.
#[derive(Default)]
pub struct Members {
    /// The lists that `kept` was made of.
    lists: Vec<Weak<[AnyOutboundHandler]>>,
    /// List and index of the first proxy of each name.
    kept: Vec<(usize, usize)>,
}

impl Group {
    /// The proxies of all its providers. `touch` marks the providers as used.
    async fn proxies(&self, touch: bool) -> ProxyList {
        let mut lists = Vec::with_capacity(self.providers.len());
        for provider in &self.providers {
            if touch {
                provider.touch().await;
            }
            lists.push(provider.proxies().await);
        }
        let mut members =
            self.members.lock().unwrap_or_else(PoisonError::into_inner);
        // A `Weak` keeps its address taken, so equal pointers are the same
        // list.
        let seen = members.lists.iter().map(Weak::as_ptr);
        if !lists.iter().map(Arc::as_ptr).eq(seen) {
            let mut names = HashSet::new();
            members.kept = lists
                .iter()
                .enumerate()
                .flat_map(|(list, proxies)| {
                    proxies.iter().enumerate().map(move |(i, p)| (list, i, p))
                })
                .filter(|(.., proxy)| names.insert(proxy.name()))
                .map(|(list, index, _)| (list, index))
                .collect();
            members.lists = lists.iter().map(Arc::downgrade).collect();
        }
        if let [list] = &lists[..]
            && list.len() == members.kept.len()
        {
            return list.clone();
        }
        members
            .kept
            .iter()
            .map(|&(list, index)| lists[list][index].clone())
            .collect()
    }
}

/// A group that sends each session through one of its proxies. Implementing
/// this makes it an [`OutboundHandler`].
pub trait SelectingGroup: GroupProxyAPIResponse {
    const PROTO: OutboundType;
    /// Whether it can send datagrams through the hops before it in a relay.
    /// Only for groups with an active proxy, whose connector support they
    /// then have.
    const RELAYS_UDP: bool = false;

    /// The proxy for a new session. A group with its own `open_stream` is only
    /// asked for datagrams, and for streams through another hop.
    fn pick(
        &self,
        sess: &Session,
        udp: bool,
    ) -> impl Future<Output = Option<AnyOutboundHandler>> + Send;

    fn carries_udp(&self) -> impl Future<Output = bool> + Send {
        async {
            match self.get_active_proxy().await {
                Some(proxy) => proxy.support_udp().await,
                None => false,
            }
        }
    }

    /// Called with the result of connecting through a picked proxy.
    fn report(
        &self,
        _proxy: &str,
        _sess: &Session,
        _connected: bool,
    ) -> impl Future<Output = ()> + Send {
        async {}
    }

    fn open_stream(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
    ) -> impl Future<Output = io::Result<ConnectedStream>> + Send {
        async move {
            let proxy = picked(self, sess, false).await?;
            let res = proxy.connect_stream(sess, resolver).await;
            self.report(proxy.name(), sess, res.is_ok()).await;
            res
        }
    }
}

async fn picked<G: SelectingGroup + ?Sized>(
    group: &G,
    sess: &Session,
    udp: bool,
) -> io::Result<AnyOutboundHandler> {
    let name = group.name();
    let proxy = group
        .pick(sess, udp)
        .await
        .ok_or_else(|| ProxyError::NoProxy(name.to_owned()))?;
    sess.record_proxy_attempt(proxy.as_ref());
    debug!("{name} use proxy {}", proxy.name());
    Ok(proxy)
}

impl<G: SelectingGroup> DialWithConnector for G {}

#[async_trait]
impl<G: SelectingGroup> OutboundHandler for G {
    fn identity(&self) -> &ProxyName {
        &self.group().name
    }

    fn proto(&self) -> OutboundType {
        G::PROTO
    }

    async fn support_udp(&self) -> bool {
        self.carries_udp().await
    }

    async fn connect_stream(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
    ) -> io::Result<ConnectedStream> {
        let stream = self.open_stream(sess, resolver).await?;
        Ok(stream.through(self))
    }

    async fn connect_datagram(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
    ) -> io::Result<ConnectedDatagram> {
        let proxy = picked(self, sess, true).await?;
        let res = proxy.connect_datagram(sess, resolver).await;
        self.report(proxy.name(), sess, res.is_ok()).await;
        Ok(res?.through(self))
    }

    async fn support_connector(&self) -> ConnectorType {
        if !G::RELAYS_UDP {
            return ConnectorType::Tcp;
        }
        match self.get_active_proxy().await {
            Some(proxy) => proxy.support_connector().await,
            None => ConnectorType::None,
        }
    }

    async fn connect_stream_with_connector(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
        connector: &dyn RemoteConnector,
    ) -> io::Result<ConnectedStream> {
        let proxy = picked(self, sess, false).await?;
        let res = proxy
            .connect_stream_with_connector(sess, resolver, connector)
            .await;
        self.report(proxy.name(), sess, res.is_ok()).await;
        Ok(res?.through_hop(self))
    }

    async fn connect_datagram_with_connector(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
        connector: &dyn RemoteConnector,
    ) -> io::Result<ConnectedDatagram> {
        if !G::RELAYS_UDP {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!("udp relay not supported for {}", self.proto()),
            ));
        }
        let proxy = picked(self, sess, true).await?;
        let res = proxy
            .connect_datagram_with_connector(sess, resolver, connector)
            .await;
        self.report(proxy.name(), sess, res.is_ok()).await;
        Ok(res?.through_hop(self))
    }

    fn try_as_group_handler(&self) -> Option<&dyn GroupProxyAPIResponse> {
        Some(self)
    }
}

/// The fields a group adds to its API entry.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GroupInfo {
    #[serde(skip_serializing_if = "Option::is_none")]
    now: Option<String>,
    icon: String,
    hidden: bool,
    test_url: String,
    all: Vec<String>,
}

/// Convenience trait for group proxy serializing API responses.
#[async_trait]
pub trait GroupProxyAPIResponse: OutboundHandler {
    fn group(&self) -> &Group;

    /// Returns all proxies in the group, which are usually stored in a list of
    /// ProxyProviders.
    async fn get_proxies(&self) -> ProxyList {
        self.group().proxies(false).await
    }

    /// Returns the current effective proxy for the group.
    /// e.g. for a selector, it returns the currently selected proxy, and for
    /// urltest, it returns the fastest proxy, etc.
    async fn get_active_proxy(&self) -> Option<AnyOutboundHandler>;

    /// Why a smart group picks what it picks for `sess`; `None` for other
    /// groups.
    async fn smart_decision(&self, _sess: &Session) -> Option<smart::SmartDecision> {
        None
    }

    /// used in the API responses.
    async fn info(&self) -> GroupInfo {
        let group = self.group();
        // Before the active proxy, which could be removed in between.
        let all = self.get_proxies().await;
        GroupInfo {
            now: self.get_active_proxy().await.map(|x| x.name().to_owned()),
            icon: group.icon.clone().unwrap_or_default(),
            hidden: false,
            test_url: group.test_url.clone().unwrap_or_default(),
            all: all.iter().map(|x| x.name().to_owned()).collect(),
        }
    }

    /// Switches to the node with the lowest delay after a manual test, ignoring
    /// the tolerance. Only url-test groups do anything here.
    fn force_fastest(&self) {}
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::Group;
    use crate::{
        app::remote_content_manager::{
            ProxyHealth,
            healthcheck::HealthCheck,
            providers::proxy_provider::{ArcProxyProvider, PlainProvider},
        },
        proxy::{
            AnyOutboundHandler,
            utils::test_utils::noop::{NoopOutboundHandler, NoopResolver},
        },
    };

    #[tokio::test]
    async fn first_proxy_of_each_name_wins_in_order() -> anyhow::Result<()> {
        let proxy = |name: &str| -> AnyOutboundHandler {
            Arc::new(NoopOutboundHandler { name: name.into() })
        };
        let provider = |name: &str, proxies| {
            let hc = HealthCheck::new(
                vec![],
                "http://example.com".into(),
                0,
                false,
                ProxyHealth::for_test(Arc::new(NoopResolver)),
            );
            Ok::<_, crate::Error>(Arc::new(PlainProvider::new(
                name.into(),
                proxies,
                hc,
            )?) as ArcProxyProvider)
        };
        let a = proxy("a");
        let providers = vec![
            provider("p1", vec![a.clone(), proxy("b"), proxy("a")])?,
            provider("p2", vec![proxy("b"), proxy("c")])?,
        ];
        let group = Group {
            providers,
            ..Default::default()
        };
        let proxies = group.proxies(false).await;
        let names: Vec<_> = proxies.iter().map(|p| p.name().to_owned()).collect();
        assert_eq!(names, ["a", "b", "c"]);
        assert!(Arc::ptr_eq(&proxies[0], &a));
        // The second call uses what the first found out.
        assert!(Arc::ptr_eq(&group.proxies(false).await[0], &a));
        Ok(())
    }
}
