//! `tests/data/plugins/direct.wasm` is built from `tests/plugins/direct`:
//! `cargo build --release --target wasm32-wasip2` there.

use anyhow::Context as _;
use std::{collections::HashMap, path::Path, sync::Arc};
use tokio_test::assert_ok;

use futures::{SinkExt, StreamExt};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, UdpSocket},
};

use super::Handler;
use crate::{
    app::{
        dns::{SystemResolver, ThreadSafeDNSResolver},
        net::OutboundInterface,
    },
    common::socket_mark::SocketMark,
    config::{
        def::PluginDef,
        internal::proxy::{OutboundProxyProtocol, builtin_types},
    },
    proxy::{
        Connected, ConnectedDatagram, ConnectedStream, DialWithConnector,
        OutboundHandler, Plugins,
        datagram::UdpPacket,
        utils::{DirectConnector, RemoteConnector},
    },
    session::{Network, Session, SocksAddr},
};

fn direct_plugin() -> Plugins {
    static PLUGINS: std::sync::LazyLock<Plugins> = std::sync::LazyLock::new(|| {
        let defs = HashMap::from([(
            "direct-plugin".to_owned(),
            PluginDef {
                path: "tests/data/plugins/direct.wasm".to_owned(),
            },
        )]);
        assert_ok!(super::load_blocking(
            &defs,
            Path::new(env!("CARGO_MANIFEST_DIR"))
        ))
    });
    PLUGINS.clone()
}

fn parse(yaml: &str) -> crate::Result<OutboundProxyProtocol> {
    serde_yaml::from_str(yaml)
        .map_err(|e| crate::Error::InvalidConfig(e.to_string()))
}

fn handler(extra: &str) -> Handler {
    let OutboundProxyProtocol::Plugin(cfg) =
        assert_ok!(parse(&format!("name: p\ntype: direct-plugin\n{extra}")))
    else {
        panic!("expected a plugin proxy");
    };
    assert_ok!(Handler::new(cfg, &direct_plugin()))
}

fn resolver() -> ThreadSafeDNSResolver {
    Arc::new(assert_ok!(SystemResolver::new(false)))
}

async fn echo_tcp() -> std::net::SocketAddr {
    let listener = assert_ok!(TcpListener::bind("127.0.0.1:0").await);
    let addr = assert_ok!(listener.local_addr());
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            tokio::spawn(async move {
                let (mut r, mut w) = s.split();
                let _ = tokio::io::copy(&mut r, &mut w).await;
            });
        }
    });
    addr
}

#[test]
fn builtin_types_come_from_the_enum() {
    let types = builtin_types();
    assert!(types.contains(&"trojan"));
    assert!(types.contains(&"direct"));
    assert!(!types.contains(&"direct-plugin"));
}

#[test]
fn unknown_type_parses_as_plugin() -> anyhow::Result<()> {
    let p = parse("name: p\ntype: my-proto\nserver: 1.2.3.4\nport: 443\nk: v")?;
    let OutboundProxyProtocol::Plugin(p) = p else {
        panic!("expected a plugin proxy");
    };
    assert_eq!(p.plugin, "my-proto");
    assert_eq!(p.server.as_deref(), Some("1.2.3.4"));
    assert_eq!(p.raw.get("k").and_then(|v| v.as_str()), Some("v"));

    Ok(())
}

#[test]
fn builtin_type_errors_are_kept() {
    let err = tokio_test::assert_err!(
        parse("name: t\ntype: trojan\nserver: a\nport: 1"),
        "trojan without a password must fail"
    )
    .to_string();
    assert!(err.contains("password"), "{err}");
}

#[test]
fn missing_plugin_is_an_error() -> anyhow::Result<()> {
    let OutboundProxyProtocol::Plugin(cfg) = parse("name: p\ntype: nope")? else {
        panic!("expected a plugin proxy");
    };
    assert!(Handler::new(cfg, &direct_plugin()).is_err());

    Ok(())
}

#[test]
fn plugin_cannot_shadow_builtin() {
    let defs = HashMap::from([(
        "trojan".to_owned(),
        PluginDef {
            path: "tests/data/plugins/direct.wasm".to_owned(),
        },
    )]);
    assert!(
        super::load_blocking(&defs, Path::new(env!("CARGO_MANIFEST_DIR"))).is_err()
    );
}

#[test]
fn config_check_rejects_plugin_named_like_builtin() -> anyhow::Result<()> {
    let cfg: crate::config::def::Config =
        "plugins:\n  trojan:\n    path: x.wasm\n".parse()?;
    let err = crate::config::internal::config::Config::try_from(cfg)
        .err()
        .context("a plugin named `trojan` must be rejected")?
        .to_string();
    assert!(err.contains("built-in"), "{err}");

    Ok(())
}

async fn round_trip(mode: &str) -> anyhow::Result<()> {
    let h = handler(&format!("mode: {mode}"));
    let target = echo_tcp().await;
    let sess = Session {
        destination: SocksAddr::Ip(target),
        ..Default::default()
    };
    let mut s = h.connect_stream(&sess, resolver()).await?.io;
    for i in 0..3 {
        let msg = vec![i as u8; 100_000];
        s.write_all(&msg).await?;
        let mut got = vec![0; msg.len()];
        s.read_exact(&mut got).await?;
        assert_eq!(got, msg);
    }
    Ok(())
}

#[tokio::test]
#[tracing_test::traced_test]
async fn plugin_logs_reach_the_host() -> anyhow::Result<()> {
    round_trip("passthrough").await?;
    assert!(logs_contain("direct plugin created"));
    Ok(())
}

#[tokio::test]
async fn tcp_passthrough() -> anyhow::Result<()> {
    round_trip("passthrough").await
}

#[tokio::test]
async fn tcp_copy() -> anyhow::Result<()> {
    round_trip("copy").await
}

#[tokio::test]
async fn tcp_connect_error_is_reported() -> anyhow::Result<()> {
    let h = handler("");
    let closed = TcpListener::bind("127.0.0.1:0").await?.local_addr()?;
    let sess = Session {
        destination: SocksAddr::Ip(closed),
        ..Default::default()
    };
    assert!(h.connect_stream(&sess, resolver()).await.is_err());

    Ok(())
}

async fn udp_round_trip(mode: &str) -> anyhow::Result<()> {
    let h = handler(&format!("mode: {mode}"));
    assert!(h.support_udp().await);

    let echo = UdpSocket::bind("127.0.0.1:0").await?;
    let target = echo.local_addr()?;
    tokio::spawn(async move {
        let mut buf = [0; 2048];
        while let Ok((n, from)) = echo.recv_from(&mut buf).await {
            let _ = echo.send_to(&buf[..n], from).await;
        }
    });

    let sess = Session {
        network: Network::Udp,
        destination: SocksAddr::Ip(target),
        ..Default::default()
    };
    let mut d = h.connect_datagram(&sess, resolver()).await?.io;
    d.send(UdpPacket::new(
        b"ping".to_vec(),
        SocksAddr::any_ipv4(),
        SocksAddr::Ip(target),
    ))
    .await?;
    let pkt = tokio::time::timeout(std::time::Duration::from_secs(5), d.next())
        .await?
        .context("UDP stream ended")?;
    assert_eq!(pkt.data, b"ping");
    assert_eq!(pkt.src_addr, SocksAddr::Ip(target));
    Ok(())
}

async fn half_close(mode: &str) -> anyhow::Result<()> {
    let h = handler(&format!("mode: {mode}"));
    let target = echo_tcp().await;
    let sess = Session {
        destination: SocksAddr::Ip(target),
        ..Default::default()
    };
    let mut s = h.connect_stream(&sess, resolver()).await?.io;
    s.write_all(b"bye").await?;
    s.shutdown().await?;
    let mut got = Vec::new();
    tokio::time::timeout(std::time::Duration::from_secs(5), s.read_to_end(&mut got))
        .await
        .context("EOF must reach the client")??;
    assert_eq!(got, b"bye");
    Ok(())
}

#[tokio::test]
async fn tcp_half_close_passthrough() -> anyhow::Result<()> {
    half_close("passthrough").await
}

#[tokio::test]
async fn tcp_half_close_copy() -> anyhow::Result<()> {
    half_close("copy").await
}

#[tokio::test]
async fn tcp_concurrent_connections() -> anyhow::Result<()> {
    let h = Arc::new(handler("mode: copy"));
    let target = echo_tcp().await;
    let tasks: Vec<_> = (0..32u8)
        .map(|i| {
            let h = h.clone();
            tokio::spawn(async move {
                let sess = Session {
                    destination: SocksAddr::Ip(target),
                    ..Default::default()
                };
                let mut s = assert_ok!(h.connect_stream(&sess, resolver()).await).io;
                let msg = vec![i; 50_000];
                assert_ok!(s.write_all(&msg).await);
                let mut got = vec![0; msg.len()];
                assert_ok!(s.read_exact(&mut got).await);
                assert_eq!(got, msg);
            })
        })
        .collect();
    for t in tasks {
        t.await?;
    }

    Ok(())
}

async fn assert_echo(
    h: &Handler,
    target: std::net::SocketAddr,
) -> anyhow::Result<()> {
    let sess = Session {
        destination: SocksAddr::Ip(target),
        ..Default::default()
    };
    let mut s = h.connect_stream(&sess, resolver()).await?.io;
    s.write_all(b"hello").await?;
    let mut got = [0; 5];
    s.read_exact(&mut got).await?;
    assert_eq!(&got, b"hello");
    Ok(())
}

#[tokio::test]
async fn instance_recovers_from_a_trap() -> anyhow::Result<()> {
    let h = handler("panic-port: 1");
    let target = echo_tcp().await;
    assert_echo(&h, target).await?;
    let bad = Session {
        destination: SocksAddr::Ip("127.0.0.1:1".parse()?),
        ..Default::default()
    };
    assert!(h.connect_stream(&bad, resolver()).await.is_err());
    assert_echo(&h, target).await?;

    Ok(())
}

/// A plugin stuck in a loop stalls its own instance, but must not hold the
/// runtime thread the rest of clash-rs runs on.
#[tokio::test]
async fn spinning_guest_code_does_not_block_the_runtime() -> anyhow::Result<()> {
    let h = Arc::new(handler("spin-port: 1"));
    let target = echo_tcp().await;
    assert_echo(&h, target).await?;
    let spinning = {
        let h = h.clone();
        tokio::spawn(async move {
            let bad = Session {
                destination: SocksAddr::Ip(assert_ok!("127.0.0.1:1".parse())),
                ..Default::default()
            };
            let _ = h.connect_stream(&bad, resolver()).await;
        })
    };
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    // This test runs on a single-threaded runtime.
    let direct = async {
        let mut s = assert_ok!(tokio::net::TcpStream::connect(target).await);
        assert_ok!(s.write_all(b"ping").await);
        let mut got = [0; 4];
        assert_ok!(s.read_exact(&mut got).await);
    };
    tokio::time::timeout(std::time::Duration::from_secs(5), direct)
        .await
        .context("the runtime stalled behind spinning guest code")?;
    spinning.abort();

    Ok(())
}

#[tokio::test]
async fn memory_limit_stops_a_greedy_plugin() -> anyhow::Result<()> {
    // A live target, so only the failed allocation can fail the connect.
    let greedy = echo_tcp().await;
    let h = handler(&format!("alloc-port: {}", greedy.port()));
    let bad = Session {
        destination: SocksAddr::Ip(greedy),
        ..Default::default()
    };
    assert!(h.connect_stream(&bad, resolver()).await.is_err());
    assert_echo(&h, echo_tcp().await).await?;
    Ok(())
}

#[tokio::test]
async fn spinning_plugin_stops_once_its_caller_is_gone() -> anyhow::Result<()> {
    let h = Arc::new(handler("spin-port: 1"));
    assert_echo(&h, echo_tcp().await).await?;
    let stopped = h
        .instance
        .lock()
        .await
        .as_ref()
        .context("missing plugin instance")?
        .stopped();
    let spinning = {
        let h = h.clone();
        tokio::spawn(async move {
            let bad = Session {
                destination: SocksAddr::Ip(assert_ok!("127.0.0.1:1".parse())),
                ..Default::default()
            };
            let _ = h.connect_stream(&bad, resolver()).await;
        })
    };
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    spinning.abort();
    assert_stops(stopped).await;
    assert_echo(&h, echo_tcp().await).await?;

    Ok(())
}

#[test]
fn memory_budget_covers_all_memories_together() -> wasmtime::Result<()> {
    use wasmtime::ResourceLimiter;
    let mut b = super::engine::MemoryBudget::default();
    let half = super::engine::MEMORY_LIMIT / 2;
    assert!(b.memory_growing(0, half, None)?);
    assert!(b.memory_growing(0, half, None)?);
    assert!(!b.memory_growing(0, 1 << 16, None)?);
    assert!(!b.memory_growing(half, half + (1 << 16), None)?);

    Ok(())
}

#[test]
fn memory_budget_is_not_kept_by_failed_growth() -> wasmtime::Result<()> {
    use wasmtime::ResourceLimiter;
    let page = 1 << 16;
    let mut b = super::engine::MemoryBudget::default();
    let big = super::engine::MEMORY_LIMIT - page;
    assert!(!b.memory_growing(0, big, Some(2 * page))?);
    assert!(b.memory_growing(0, 2 * page, Some(2 * page))?);
    b.memory_grow_failed(wasmtime::format_err!("oom"))?;
    assert!(b.memory_growing(0, big, None)?);

    Ok(())
}

#[tokio::test]
async fn udp_support_is_known_after_start_without_starting_early()
-> anyhow::Result<()> {
    let h = handler("udp: false");
    assert!(h.support_udp().await, "assumed before the plugin starts");
    assert!(
        h.instance.lock().await.is_none(),
        "asking must not start it"
    );
    let sess = Session {
        network: Network::Udp,
        destination: SocksAddr::Ip("127.0.0.1:9".parse()?),
        ..Default::default()
    };
    let err = h
        .connect_datagram(&sess, resolver())
        .await
        .err()
        .context("expected failure")?;
    assert!(err.to_string().contains("does not support UDP"), "{err}");
    assert!(!h.support_udp().await);

    Ok(())
}

#[tokio::test]
async fn resolve_works_without_a_dialer_proxy() -> anyhow::Result<()> {
    let h = handler("resolve-first: true");
    let target = echo_tcp().await;
    let sess = Session {
        destination: SocksAddr::Domain("localhost".into(), target.port()),
        ..Default::default()
    };
    let mut s = h.connect_stream(&sess, resolver()).await?.io;
    s.write_all(b"ping").await?;
    let mut got = [0; 4];
    s.read_exact(&mut got).await?;
    assert_eq!(&got, b"ping");

    Ok(())
}

#[tokio::test]
async fn resolve_is_refused_with_a_dialer_proxy() -> anyhow::Result<()> {
    let h = handler("resolve-first: true\ndialer-proxy: upstream");
    h.register_connector(Arc::new(RecordingConnector::default()))
        .await;
    let sess = Session {
        destination: SocksAddr::Domain("localhost".into(), 9),
        ..Default::default()
    };
    let err = h
        .connect_stream(&sess, resolver())
        .await
        .err()
        .context("expected failure")?;
    assert!(err.to_string().contains("dialer-proxy"), "{err}");

    Ok(())
}

#[tokio::test]
async fn invalid_alpn_is_an_error_not_a_panic() -> anyhow::Result<()> {
    let h = handler("tls-alpn: ['']");
    let sess = Session {
        destination: SocksAddr::Ip(echo_tcp().await),
        ..Default::default()
    };
    let err = h
        .connect_stream(&sess, resolver())
        .await
        .err()
        .context("expected failure")?;
    assert!(err.to_string().contains("ALPN"), "{err}");

    Ok(())
}

async fn close_datagram(mode: &str) -> anyhow::Result<()> {
    let h = handler(&format!("mode: {mode}"));
    let sess = Session {
        network: Network::Udp,
        destination: SocksAddr::Ip("127.0.0.1:9".parse()?),
        ..Default::default()
    };
    let d = h.connect_datagram(&sess, resolver()).await?.io;
    let before = h
        .instance
        .lock()
        .await
        .clone()
        .context("missing plugin instance")?;
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    drop(d);
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    assert!(before.is_alive(), "closing a datagram stopped the instance");
    assert_echo(&h, echo_tcp().await).await?;
    let after = h
        .instance
        .lock()
        .await
        .clone()
        .context("missing plugin instance")?;
    assert!(Arc::ptr_eq(&before, &after));
    Ok(())
}

/// Once the handler and every connection are gone, the instance must stop.
async fn assert_stops(stopped: tokio_util::sync::CancellationToken) {
    assert_ok!(
        tokio::time::timeout(std::time::Duration::from_secs(5), stopped.cancelled())
            .await,
        "instance still running after its connections closed"
    );
}

async fn udp_session_releases_the_instance(mode: &str) -> anyhow::Result<()> {
    let h = handler(&format!("mode: {mode}"));
    let silent = UdpSocket::bind("127.0.0.1:0").await?;
    let sess = Session {
        network: Network::Udp,
        destination: SocksAddr::Ip(silent.local_addr()?),
        ..Default::default()
    };
    let mut d = h.connect_datagram(&sess, resolver()).await?.io;
    d.send(UdpPacket::new(
        b"ping".to_vec(),
        SocksAddr::any_ipv4(),
        SocksAddr::Ip(silent.local_addr()?),
    ))
    .await?;
    let stopped = h
        .instance
        .lock()
        .await
        .as_ref()
        .context("missing plugin instance")?
        .stopped();
    drop(d);
    drop(h);
    assert_stops(stopped).await;
    Ok(())
}

#[tokio::test]
async fn udp_session_releases_the_instance_passthrough() -> anyhow::Result<()> {
    udp_session_releases_the_instance("passthrough").await
}

#[tokio::test]
async fn udp_session_releases_the_instance_copy() -> anyhow::Result<()> {
    udp_session_releases_the_instance("copy").await
}

async fn tcp_session_releases_the_instance(mode: &str) -> anyhow::Result<()> {
    let h = handler(&format!("mode: {mode}"));
    // Accepts and holds connections without ever reading or writing.
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let target = listener.local_addr()?;
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((s, _)) = listener.accept().await {
            held.push(s);
        }
    });
    let sess = Session {
        destination: SocksAddr::Ip(target),
        ..Default::default()
    };
    let s = h.connect_stream(&sess, resolver()).await?.io;
    let stopped = h
        .instance
        .lock()
        .await
        .as_ref()
        .context("missing plugin instance")?
        .stopped();
    drop(s);
    drop(h);
    assert_stops(stopped).await;
    Ok(())
}

#[tokio::test]
async fn tcp_session_releases_the_instance_passthrough() -> anyhow::Result<()> {
    tcp_session_releases_the_instance("passthrough").await
}

#[tokio::test]
async fn tcp_session_releases_the_instance_copy() -> anyhow::Result<()> {
    tcp_session_releases_the_instance("copy").await
}

#[tokio::test]
async fn connections_outlive_the_handler() -> anyhow::Result<()> {
    let h = handler("mode: copy");
    let target = echo_tcp().await;
    let sess = Session {
        destination: SocksAddr::Ip(target),
        ..Default::default()
    };
    let mut s = h.connect_stream(&sess, resolver()).await?.io;
    drop(h);
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    s.write_all(b"still here").await?;
    let mut got = [0; 10];
    s.read_exact(&mut got).await?;
    assert_eq!(&got, b"still here");

    Ok(())
}

#[test]
fn provider_entries_reach_plugins() {
    let mapping = HashMap::from([
        ("name".to_owned(), serde_yaml::Value::from("p")),
        ("type".to_owned(), serde_yaml::Value::from("direct-plugin")),
    ]);
    assert!(matches!(
        OutboundProxyProtocol::try_from(mapping),
        Ok(OutboundProxyProtocol::Plugin(_))
    ));
}

#[test]
fn non_string_dialer_proxy_is_rejected() {
    assert!(parse("name: p\ntype: x\ndialer-proxy: [a]").is_err());
}

#[tokio::test]
async fn unavailable_dialer_proxy_is_not_bypassed() -> anyhow::Result<()> {
    let h = handler("dialer-proxy: upstream");
    let sess = Session {
        destination: SocksAddr::Ip(echo_tcp().await),
        ..Default::default()
    };
    let err = h
        .connect_stream(&sess, resolver())
        .await
        .err()
        .context("expected failure")?;
    assert!(err.to_string().contains("upstream"), "{err}");

    Ok(())
}

/// Records what the plugin's dials ask for, then dials direct without the
/// mark (setting one needs privileges).
#[derive(Debug, Default)]
struct RecordingConnector(std::sync::Mutex<Vec<(String, u16, Option<SocketMark>)>>);

#[async_trait::async_trait]
impl RemoteConnector for RecordingConnector {
    async fn connect_stream(
        &self,
        resolver: ThreadSafeDNSResolver,
        address: &str,
        port: u16,
        iface: Option<&OutboundInterface>,
        packet_mark: Option<SocketMark>,
    ) -> std::io::Result<ConnectedStream> {
        assert_ok!(self.0.lock()).push((address.to_owned(), port, packet_mark));
        DirectConnector
            .connect_stream(resolver, address, port, iface, None)
            .await
            .map(|opened| opened.through("upstream"))
    }

    async fn connect_datagram(
        &self,
        _: ThreadSafeDNSResolver,
        _: SocksAddr,
        _: Option<&OutboundInterface>,
        _: Option<SocketMark>,
    ) -> std::io::Result<ConnectedDatagram> {
        unimplemented!()
    }
}

#[tokio::test]
async fn dials_go_through_the_dialer_proxy() -> anyhow::Result<()> {
    let h = handler("mode: passthrough\ndialer-proxy: upstream");
    let recorder = Arc::new(RecordingConnector::default());
    h.register_connector(recorder.clone()).await;
    let target = echo_tcp().await;
    let sess = Session {
        destination: SocksAddr::Ip(target),
        so_mark: Some(SocketMark::from(42)),
        ..Default::default()
    };
    let opened = h.connect_stream(&sess, resolver()).await?;
    assert_eq!(opened.names(), [h.name(), "upstream"]);
    let mut s = opened.io;
    s.write_all(b"ping").await?;
    let mut got = [0; 4];
    s.read_exact(&mut got).await?;
    assert_eq!(&got, b"ping");
    assert_eq!(
        *assert_ok!(recorder.0.lock()),
        vec![(
            target.ip().to_string(),
            target.port(),
            Some(SocketMark::from(42))
        )]
    );

    Ok(())
}

#[tokio::test]
async fn dials_over_different_proxies_name_none() -> std::io::Result<()> {
    let dialer = handler("").dialer(&Session::default(), resolver()).await?;
    let chain = || {
        dialer
            .chain
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    };
    dialer.opened(Connected::new((), "a"));
    dialer.opened(Connected::new((), "a"));
    assert_eq!(chain(), Some(vec!["a".into()]));
    dialer.opened(Connected::new((), "b"));
    dialer.opened(Connected::new((), "b"));
    assert_eq!(chain(), Some(vec![]));
    Ok(())
}

#[tokio::test]
async fn udp_passthrough() -> anyhow::Result<()> {
    udp_round_trip("passthrough").await
}

#[tokio::test]
async fn udp_copy() -> anyhow::Result<()> {
    udp_round_trip("copy").await
}

#[tokio::test]
async fn closing_a_datagram_keeps_the_instance_passthrough() -> anyhow::Result<()> {
    close_datagram("passthrough").await
}

#[tokio::test]
async fn closing_a_datagram_keeps_the_instance_copy() -> anyhow::Result<()> {
    close_datagram("copy").await
}
