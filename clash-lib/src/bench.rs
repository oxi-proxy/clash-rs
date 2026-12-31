//! Internals used by the benchmarks in `benches/`. Not a stable API.

use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::Arc,
};

use async_trait::async_trait;
use hickory_proto::op;
use prost::Message;
use uuid::Uuid;

use crate::{
    app::{
        dispatcher::proxy_quality::ProxyQualityStats,
        dns::{ClashResolver, DnsError, ResolverKind},
        geodata::{
            GeoData,
            geodata_proto::{Domain, GeoSite, GeoSiteList, domain::Type},
        },
        router::rules::geodata::DomainGroupMatcher,
    },
    config::internal::rule::RuleType,
    proxy::OutboundType,
    session::ProxyName,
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

/// Synthetic `geosite.dat` bytes with suffix, exact, plain, and regex entries.
pub fn synthetic_geosite(
    categories: usize,
    suffix_domains_per_category: usize,
) -> Vec<u8> {
    let mut entries = Vec::with_capacity(categories);
    for category in 0..categories {
        let mut domains =
            Vec::with_capacity(suffix_domains_per_category.saturating_add(3));
        for index in 0..suffix_domains_per_category {
            domains.push(Domain {
                r#type: Type::Domain.into(),
                value: format!("host{index}.cat{category}.example"),
                attribute: Vec::new(),
            });
        }
        domains.push(Domain {
            r#type: Type::Full.into(),
            value: format!("exact.cat{category}.example"),
            attribute: Vec::new(),
        });
        domains.push(Domain {
            r#type: Type::Plain.into(),
            value: format!("keyword{category}"),
            attribute: Vec::new(),
        });
        domains.push(Domain {
            r#type: Type::Regex.into(),
            value: format!(r"^regex{category}-[0-9]+\.example$"),
            attribute: Vec::new(),
        });
        entries.push(GeoSite {
            country_code: format!("C{category:02}"),
            domain: domains,
        });
    }
    GeoSiteList { entry: entries }.encode_to_vec()
}

pub struct GeositeData(GeoData);

impl GeositeData {
    pub fn decode_and_validate(bytes: &[u8]) -> crate::Result<Self> {
        let data = GeoData::decode(bytes)?;
        data.validate()?;
        Ok(Self(data))
    }

    pub fn build_matcher(&self, code: &str) -> crate::Result<GeositeMatcher> {
        let matcher = self.0.compile(code)?;
        Ok(GeositeMatcher(Box::new(matcher)))
    }
}

pub struct GeositeMatcher(Box<dyn DomainGroupMatcher>);

impl GeositeMatcher {
    pub fn apply(&self, domain: &str) -> bool {
        self.0.apply(domain)
    }
}

pub struct ProxyQualityBench {
    stats: ProxyQualityStats,
    proxies: Vec<(ProxyName, OutboundType)>,
    run: u64,
    oldest_id: Uuid,
    sample_capacity: usize,
}

impl ProxyQualityBench {
    pub fn full() -> Self {
        let stats = ProxyQualityStats::default();
        stats.start_run("codspeed-bench");
        let run = stats.run();
        let proxies = vec![(
            ProxyName::new("bench-proxy", None),
            OutboundType::Shadowsocks,
        )];
        let sample_capacity = stats.report(|_| HashMap::new()).sample_capacity;
        let oldest_id = Uuid::from_u128(1);
        for index in 0..sample_capacity {
            stats.record(
                run,
                &proxies,
                Uuid::from_u128(index as u128 + 1),
                Some(1.0),
                true,
            );
        }
        Self {
            stats,
            proxies,
            run,
            oldest_id,
            sample_capacity,
        }
    }

    pub fn sample_capacity(&self) -> usize {
        self.sample_capacity
    }

    pub fn record_first_response_oldest(&self) {
        self.stats.record_first_response(
            self.run,
            &self.proxies,
            self.oldest_id,
            2.0,
        );
    }

    pub fn history_len(&self) -> usize {
        self.proxies
            .first()
            .and_then(|(proxy, _)| self.stats.history(proxy, |_| HashMap::new()))
            .map_or(0, |history| history.samples.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn geosite_and_proxy_quality_fixtures_hit_intended_paths() -> crate::Result<()> {
        let bytes = synthetic_geosite(16, 512);
        let data = GeositeData::decode_and_validate(&bytes)?;
        let matcher = data.build_matcher("C15")?;
        assert!(matcher.apply("sub.host511.cat15.example"));
        assert!(matcher.apply("exact.cat15.example"));
        assert!(matcher.apply("my-keyword15-domain"));
        assert!(matcher.apply("regex15-42.example"));
        assert!(!matcher.apply("unmatched.invalid"));

        let quality = ProxyQualityBench::full();
        quality.record_first_response_oldest();
        assert_eq!(quality.history_len(), quality.sample_capacity());
        Ok(())
    }
}
