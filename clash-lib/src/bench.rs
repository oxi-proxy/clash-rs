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
        entries.push(
            GeoSite {
                country_code: format!("C{category:02}"),
                domain: domains,
            }
            .encode_to_vec(),
        );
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
            sample_capacity,
        }
    }

    pub fn sample_capacity(&self) -> usize {
        self.sample_capacity
    }

    pub fn record(&self, id: u128) {
        self.stats.record(
            self.run,
            &self.proxies,
            Uuid::from_u128(id),
            Some(1.0),
            true,
        );
    }

    pub fn record_first_response(&self, id: u128) {
        self.stats.record_first_response(
            self.run,
            &self.proxies,
            Uuid::from_u128(id),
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

pub use crate::common::trie::StringTrie;

pub async fn domain_rules() -> crate::Result<impl Fn(&str) -> bool> {
    use crate::{
        app::{
            dns::RuleSets,
            remote_content_manager::providers::rule_provider::{
                RuleProviderImpl, RuleProviderOptions, ThreadSafeRuleProvider,
            },
        },
        config::def::RuleSetBehavior,
    };
    let provider: ThreadSafeRuleProvider =
        Arc::new(RuleProviderImpl::new(RuleProviderOptions {
            inline_rules: Some(
                (0..1024).map(|i| format!("+.site{i}.example")).collect(),
            ),
            ..RuleProviderOptions::for_test("domains", RuleSetBehavior::Domain)
        }));
    provider.initialize().await?;
    let rules = RuleSets::default();
    let names = ["domains".to_owned()];
    rules.bind(&HashMap::from([(names[0].clone(), provider.clone())]));
    Ok(move |domain: &str| {
        // The resolver holds weak references to providers.
        let _keep_alive = &provider;
        rules.matches(&names, domain)
    })
}

pub struct RuntimeFixture {
    state: Arc<crate::app::api::AppState>,
    _cwd: tempfile::TempDir,
}

impl RuntimeFixture {
    pub async fn new(yaml: String) -> crate::Result<Self> {
        crate::setup_default_crypto_provider();
        let cwd = tempfile::tempdir()?;
        let cfg = crate::Config::Str(yaml).try_parse()?;
        let components =
            crate::create_components(cwd.path().into(), "cache.db", cfg, None)
                .await?;
        let state = Arc::new(crate::app::api::AppState {
            log_source_tx: tokio::sync::broadcast::channel(1).0,
            components: Arc::new(std::sync::RwLock::new(Arc::new(components))),
            global: Arc::new(crate::GlobalState {
                reload_tx: tokio::sync::mpsc::channel(1).0,
                cwd: String::new(),
                config_path: None,
            }),
            process: crate::app::process::ProcessControl::new(false, None),
            closing: Default::default(),
        });
        Ok(Self { state, _cwd: cwd })
    }

    pub async fn providers(&self) -> axum::response::Response {
        use axum::{extract::State, response::IntoResponse};
        crate::app::api::handlers::provider::get_providers(State(self.state.clone()))
            .await
            .into_response()
    }

    /// Poll on an entered, idle current-thread runtime so spawned outbound
    /// tasks cannot run or touch a socket before the session is dropped.
    pub fn udp_dispatch(&self, warm: bool) -> impl FnMut() + use<> {
        use crate::proxy::datagram::{ChannelDatagram, UdpPacket};
        use std::task::{Context, Waker};
        let (inbound, tx, _) = ChannelDatagram::channel(1);
        let mut session =
            Box::pin(self.state.components().dispatcher.datagram_session(
                Session {
                    network: crate::session::Network::Udp,
                    ..Default::default()
                },
                Box::new(inbound),
                Some("DIRECT".into()),
            ));
        let mut dispatch = move || {
            let packet = UdpPacket::new(
                vec![0; 512],
                SocksAddr::Ip(([127, 0, 0, 1], 1234).into()),
                SocksAddr::Ip(([192, 0, 2, 1], 443).into()),
            );
            assert!(tx.try_send(packet).is_ok());
            assert!(
                session
                    .as_mut()
                    .poll(&mut Context::from_waker(Waker::noop()))
                    .is_pending()
            );
            assert_eq!(tx.capacity(), 1);
        };
        if warm {
            dispatch();
        }
        dispatch
    }
}

pub use crate::proxy::transport::{TLSOptions, TlsClient};

pub fn grpc_encode(data: &[u8]) -> bytes::Bytes {
    crate::proxy::transport::grpc::encode_buf(data)
}

pub fn salamander() -> impl Fn(&mut [u8]) {
    let obfs = crate::proxy::hysteria2::salamander::SalamanderObfs::new(
        b"benchmark-key".to_vec(),
    );
    move |data| obfs.obfs(b"12345678", data)
}

pub fn anytls_padding() -> impl Sized {
    crate::proxy::anytls::default_padding()
}

pub fn shadowsocks_config() -> impl Fn() -> std::io::Result<()> {
    use crate::proxy::shadowsocks::outbound::{Handler, HandlerOptions};
    let handler = Handler::new(HandlerOptions {
        name: ProxyName::new("ss", None),
        common_opts: Default::default(),
        server: "192.0.2.1".into(),
        port: 443,
        password: "benchmark-password".into(),
        cipher: "aes-128-gcm".into(),
        plugin: None,
        udp: false,
    });
    move || {
        std::hint::black_box(handler.server_config()?);
        Ok(())
    }
}

pub fn trojan_handshake() -> impl Fn() -> std::io::Result<()> {
    use crate::proxy::trojan::{Handler, HandlerOptions};
    let handler = Handler::new(HandlerOptions {
        name: ProxyName::new("trojan", None),
        common_opts: Default::default(),
        server: "192.0.2.1".into(),
        port: 443,
        password: "benchmark-password".into(),
        udp: false,
        tls: None,
        transport: None,
    });
    let session = Session {
        destination: SocksAddr::Domain("example.org".into(), 443),
        ..Default::default()
    };
    move || {
        let (stream, _peer) = tokio::io::duplex(256);
        futures::executor::block_on(handler.inner_proxy_stream(
            Box::new(stream),
            &session,
            false,
        ))?;
        Ok(())
    }
}

/// Leave the next h2 DATA frame entirely inside a gRPC payload.
pub async fn grpc_continuation(
    size: usize,
) -> std::io::Result<impl tokio::io::AsyncRead + Unpin> {
    use tokio::io::AsyncReadExt;
    let (mut stream, _body, mut send) =
        crate::proxy::transport::grpc::pair_with_status(http::StatusCode::OK)
            .await?;
    let wire = grpc_encode(&vec![42; size + 1]);
    let split = wire.len() - size;
    send.send_data(wire.slice(..split), false)
        .map_err(std::io::Error::other)?;
    send.send_data(wire.slice(split..), true)
        .map_err(std::io::Error::other)?;
    assert_eq!(stream.read_u8().await?, 42);
    Ok(stream)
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
        quality.record_first_response(1);
        assert_eq!(quality.history_len(), quality.sample_capacity());
        Ok(())
    }
}
