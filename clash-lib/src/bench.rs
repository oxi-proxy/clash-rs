//! Internals used by the benchmarks in `benches/`. Not a stable API.

use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::Arc,
};

use async_trait::async_trait;
use hickory_proto::op;

use crate::{
    app::dns::{ClashResolver, DnsError, ResolverKind},
    config::internal::rule::RuleType,
};
pub use crate::{
    common::{
        crypto::AeadAlgorithm,
        io::chunked::{ChunkDecoder, ChunkEncoder, Frame},
    },
    proxy::vmess::VmessCodec,
    session::{Session, SocksAddr},
};

/// A router whose resolver answers from a fixed table, so matching never
/// waits on the network.
pub struct Router(crate::app::router::Router);

impl Router {
    /// `rules` are rule lines as written in a config, such as
    /// `DOMAIN-SUFFIX,example.com,DIRECT`.
    pub fn new(
        rules: &[String],
        hosts: HashMap<String, IpAddr>,
    ) -> crate::Result<Self> {
        let rules = rules
            .iter()
            .map(|line| line.parse::<RuleType>())
            .collect::<Result<Vec<_>, _>>()?;
        crate::app::router::Router::new(
            rules,
            HashMap::new(),
            Arc::new(HostsResolver(hosts)),
            None,
            None,
            None,
            String::new(),
        )
        .map(Self)
    }

    /// The target of the first rule that matches `sess`.
    pub async fn match_route(&self, sess: &mut Session) -> &str {
        self.0.match_route(sess).await.0
    }
}

struct HostsResolver(HashMap<String, IpAddr>);

#[async_trait]
impl ClashResolver for HostsResolver {
    async fn resolve(
        &self,
        host: &str,
        _enhanced: bool,
    ) -> Result<Option<IpAddr>, DnsError> {
        Ok(self.0.get(host).copied())
    }

    async fn resolve_v4(
        &self,
        host: &str,
        _enhanced: bool,
    ) -> Result<Vec<Ipv4Addr>, DnsError> {
        Ok(match self.0.get(host) {
            Some(IpAddr::V4(ip)) => vec![*ip],
            _ => vec![],
        })
    }

    async fn resolve_v6(
        &self,
        host: &str,
        _enhanced: bool,
    ) -> Result<Vec<Ipv6Addr>, DnsError> {
        Ok(match self.0.get(host) {
            Some(IpAddr::V6(ip)) => vec![*ip],
            _ => vec![],
        })
    }

    async fn cached_for(&self, _ip: IpAddr) -> Option<String> {
        None
    }

    async fn exchange(
        &self,
        _message: &op::Message,
    ) -> Result<op::Message, DnsError> {
        Err(DnsError::SystemResolver)
    }

    async fn reverse_lookup(&self, _ip: IpAddr) -> Option<String> {
        None
    }

    async fn is_fake_ip(&self, _ip: IpAddr) -> bool {
        false
    }

    fn fake_ip_enabled(&self) -> bool {
        false
    }

    fn ipv6(&self) -> bool {
        false
    }

    fn set_ipv6(&self, _enable: bool) {}

    fn kind(&self) -> ResolverKind {
        ResolverKind::System
    }
}
