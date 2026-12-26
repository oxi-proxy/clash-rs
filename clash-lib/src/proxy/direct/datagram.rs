use crate::{
    app::dns::ThreadSafeDNSResolver,
    common::errors::ProxyError,
    proxy::{
        datagram::{PacketIo, UdpPacket, check_sent},
        utils::ToCanonical,
    },
    session::{ConnectDiagnostics, ConnectStageName, SocksAddr},
};
use hashlink::LruCache;
use std::{
    future::Future,
    io,
    net::{IpAddr, SocketAddr, SocketAddrV6},
    ops::Range,
    pin::Pin,
    task::{Context, Poll, ready},
    time::{Duration, Instant},
};
use tokio::{io::ReadBuf, net::UdpSocket, task::JoinHandle};

// Match the dispatcher's per-session destination budget. A busy server
// must not keep an unlimited number of historical names alive.
const MAX_DESTINATIONS: usize = 256;
const UDP_DOMAIN_MAP_TTL: Duration = Duration::from_secs(60);
/// A recent reply can extend a busy flow just past the refresh boundary.
const UDP_REPLY_GRACE: Duration = Duration::from_secs(10);

/// A packet accepted for sending.
///
/// ```text
/// start_send(ip) ──────────────────────────────▶ Ready ──sent──▶ (gone)
/// start_send(domain) ──▶ Resolving ──resolved──▶ Ready
///                            └──── dns error ───▶ (dropped)
/// ```
pub(crate) enum DirectOutgoing {
    /// DNS lookup for a domain destination is in flight. A spawned task
    /// (`JoinHandle` is `Send + Sync`) keeps the datagram `Sync`.
    Resolving {
        pkt: UdpPacket,
        task: JoinHandle<io::Result<SocketAddr>>,
    },
    Ready {
        pkt: UdpPacket,
        dst: SocketAddr,
    },
}

impl Drop for DirectOutgoing {
    fn drop(&mut self) {
        if let Self::Resolving { task, .. } = self {
            task.abort();
        }
    }
}

// A socket address may serve several domains. The last sender determines
// the logical source, but replies are evidence for all live mappings to it.
struct ReplyRoute {
    logical: SocksAddr,
    active: Instant,
    replies: Option<Range<Instant>>,
}

impl ReplyRoute {
    fn new(logical: SocksAddr, active: Instant) -> Self {
        Self {
            logical,
            active,
            replies: None,
        }
    }

    fn received(&mut self, now: Instant) {
        self.active = now;
        let until = now + UDP_REPLY_GRACE;
        match &mut self.replies {
            Some(window) if now < window.end => window.end = until,
            _ => self.replies = Some(now..until),
        }
    }
}

// A reply after a gap cannot bring an expired mapping back to life.
fn is_current(
    routes: &LruCache<SocketAddr, ReplyRoute>,
    (server, expires): &(SocketAddr, Instant),
    now: Instant,
) -> bool {
    now < *expires
        || routes
            .peek(server)
            .and_then(|route| route.replies.as_ref())
            .is_some_and(|window| window.start < *expires && now < window.end)
}

/// Plain UDP socket for the DIRECT outbound.
pub(crate) struct DirectUdpIo {
    socket: UdpSocket,
    resolver: ThreadSafeDNSResolver,
    diagnostics: ConnectDiagnostics,
    /// The socket is AF_INET6 (dual-stack): IPv4 destinations need mapping.
    is_ipv6: bool,
    recv_buf: Vec<u8>,
    // real upstream IP → dst_addr of the most recent outgoing packet to that
    // IP; used in poll_recv to translate src_addr back to dst_addr.
    ip_to_logical: LruCache<SocketAddr, ReplyRoute>,
    last_sweep: Instant,
    /// Logical endpoint → (server, expiry). Traffic on one port must not
    /// extend the lifetime of an unrelated flow on another port.
    resolved: LruCache<SocksAddr, (SocketAddr, Instant)>,
}

impl DirectUdpIo {
    pub fn new(socket: UdpSocket, resolver: ThreadSafeDNSResolver) -> Self {
        Self::with_diagnostics(socket, resolver, ConnectDiagnostics::default())
    }

    pub fn with_diagnostics(
        socket: UdpSocket,
        resolver: ThreadSafeDNSResolver,
        diagnostics: ConnectDiagnostics,
    ) -> Self {
        let is_ipv6 = socket.local_addr().is_ok_and(|a| a.is_ipv6());
        Self {
            socket,
            resolver,
            diagnostics,
            is_ipv6,
            recv_buf: vec![0u8; 65535],
            ip_to_logical: LruCache::new(MAX_DESTINATIONS),
            last_sweep: Instant::now(),
            resolved: LruCache::new(MAX_DESTINATIONS),
        }
    }

    fn sweep(&mut self, now: Instant) {
        if now.duration_since(self.last_sweep) < UDP_DOMAIN_MAP_TTL {
            return;
        }
        self.resolved
            .retain(|_, mapping| is_current(&self.ip_to_logical, mapping, now));
        self.ip_to_logical.retain(|_, route| {
            now.duration_since(route.active) < UDP_DOMAIN_MAP_TTL
        });
        self.last_sweep = now;
    }

    fn spawn_resolve(
        &self,
        domain: String,
        port: u16,
    ) -> JoinHandle<io::Result<SocketAddr>> {
        let is_ipv6 = self.is_ipv6;
        let resolver = self.resolver.clone();
        let diagnostics = self.diagnostics.clone();
        tokio::spawn(async move {
            let started = Instant::now();
            let result = async {
                let ip = if is_ipv6 {
                    resolver.resolve(&domain, false).await?
                } else {
                    resolver
                        .resolve_v4(&domain, false)
                        .await?
                        .first()
                        .copied()
                        .map(IpAddr::V4)
                };
                match ip {
                    Some(ip) => Ok(SocketAddr::from((ip, port)).to_canonical()),
                    None => Err(ProxyError::Resolve(domain.clone()).into()),
                }
            }
            .await;
            diagnostics.record(ConnectStageName::DestinationDns, started, &result);
            result
        })
    }
}

impl PacketIo for DirectUdpIo {
    type Outgoing = DirectOutgoing;

    fn prepare(&mut self, pkt: UdpPacket) -> io::Result<DirectOutgoing> {
        let now = Instant::now();
        self.sweep(now);
        Ok(match &pkt.dst_addr {
            SocksAddr::Ip(addr) => DirectOutgoing::Ready {
                dst: addr.to_canonical(),
                pkt,
            },
            SocksAddr::Domain(domain, port) => {
                match self.resolved.get(&pkt.dst_addr) {
                    Some(mapping @ (dst, _))
                        if is_current(&self.ip_to_logical, mapping, now) =>
                    {
                        DirectOutgoing::Ready { dst: *dst, pkt }
                    }
                    _ => DirectOutgoing::Resolving {
                        task: self.spawn_resolve(domain.clone(), *port),
                        pkt,
                    },
                }
            }
        })
    }

    fn poll_send(
        &mut self,
        cx: &mut Context<'_>,
        out: &mut DirectOutgoing,
    ) -> Poll<io::Result<()>> {
        if let DirectOutgoing::Resolving { pkt, task } = out {
            let dst = match ready!(Pin::new(task).poll(cx)) {
                Ok(res) => res?,
                Err(e) => return Poll::Ready(Err(io::Error::other(e))),
            };
            self.resolved.insert(
                pkt.dst_addr.clone(),
                (dst, Instant::now() + UDP_DOMAIN_MAP_TTL),
            );
            *out = DirectOutgoing::Ready {
                pkt: std::mem::take(pkt),
                dst,
            };
        }
        let DirectOutgoing::Ready { pkt, dst } = out else {
            unreachable!("resolved above");
        };
        let dst = *dst;
        // A dual-stack AF_INET6 socket needs IPv4 destinations as
        // IPv4-mapped addresses, or sendto fails with EINVAL.
        let send_dst =
            match dst {
                SocketAddr::V4(v4) if self.is_ipv6 => SocketAddr::V6(
                    SocketAddrV6::new(v4.ip().to_ipv6_mapped(), v4.port(), 0, 0),
                ),
                _ => dst,
            };
        let n = ready!(self.socket.poll_send_to(cx, &pkt.data, send_dst))?;

        let now = Instant::now();
        let logical = std::mem::take(&mut pkt.dst_addr);
        if let Some(route) = self.ip_to_logical.get_mut(&dst) {
            route.logical = logical;
            route.active = now;
        } else {
            self.ip_to_logical
                .insert(dst, ReplyRoute::new(logical, now));
        }
        Poll::Ready(check_sent(n, pkt.data.len()))
    }

    fn poll_recv(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<UdpPacket>> {
        let mut buf = ReadBuf::new(&mut self.recv_buf);
        // Dual-stack sockets report IPv4 senders as ::ffff:x.x.x.x;
        // canonicalize so ip_to_logical lookups match.
        let src = ready!(self.socket.poll_recv_from(cx, &mut buf))?.to_canonical();
        let now = Instant::now();
        let src_addr = if let Some(route) = self
            .ip_to_logical
            .get_mut(&src)
            .filter(|r| now.duration_since(r.active) < UDP_DOMAIN_MAP_TTL)
        {
            route.received(now);
            route.logical.clone()
        } else {
            src.into()
        };
        Poll::Ready(Ok(UdpPacket {
            data: buf.filled().to_vec(),
            src_addr,
            dst_addr: SocksAddr::any_ipv4(),
            ..Default::default()
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{app::dns::MockClashResolver, proxy::datagram::PacketDatagram};
    use futures::{SinkExt, StreamExt};
    use std::{collections::HashSet, net::Ipv4Addr, sync::Arc, time::Duration};
    use tokio::net::UdpSocket;

    /// Spawn a loopback UDP echo server; returns its port.
    async fn spawn_echo_server() -> u16 {
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = sock.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            loop {
                let Ok((n, peer)) = sock.recv_from(&mut buf).await else {
                    break;
                };
                let _ = sock.send_to(&buf[..n], peer).await;
            }
        });
        port
    }

    /// Build a direct datagram backed by a loopback socket with a mock
    /// resolver that maps every domain to `127.0.0.1`.
    async fn make_datagram() -> PacketDatagram<DirectUdpIo> {
        let mut resolver = MockClashResolver::new();
        resolver
            .expect_resolve_v4()
            .returning(|_, _| Ok(vec![Ipv4Addr::LOCALHOST]));
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        PacketDatagram::new(DirectUdpIo::new(udp, Arc::new(resolver)))
    }

    #[tokio::test]
    async fn test_single_dest_domain_src_addr_restored() {
        let echo_port = spawn_echo_server().await;
        let mut datagram = make_datagram().await;

        let dst = SocksAddr::Domain("echo.test".to_owned(), echo_port);
        datagram
            .send(UdpPacket {
                data: b"hello".to_vec(),
                dst_addr: dst.clone(),
                ..Default::default()
            })
            .await
            .unwrap();

        let pkt = tokio::time::timeout(Duration::from_secs(2), datagram.next())
            .await
            .expect("timed out")
            .expect("stream ended");

        assert_eq!(pkt.src_addr, dst, "src_addr must be restored to the domain");
        assert_eq!(pkt.data, b"hello");
    }

    /// A single outbound socket sends to **two** different domain destinations
    /// (1→N); each response must carry the correct logical src_addr.
    #[tokio::test]
    async fn test_multi_dest_1_to_n_src_addr_restored() {
        let port_a = spawn_echo_server().await;
        let port_b = spawn_echo_server().await;
        let mut datagram = make_datagram().await;

        let dst_a = SocksAddr::Domain("echo1.test".to_owned(), port_a);
        let dst_b = SocksAddr::Domain("echo2.test".to_owned(), port_b);

        // One socket, two destinations — 1→N.
        datagram
            .send(UdpPacket {
                data: b"to-a".to_vec(),
                dst_addr: dst_a.clone(),
                ..Default::default()
            })
            .await
            .unwrap();
        datagram
            .send(UdpPacket {
                data: b"to-b".to_vec(),
                dst_addr: dst_b.clone(),
                ..Default::default()
            })
            .await
            .unwrap();

        // Responses may arrive in any order.
        let timeout = Duration::from_secs(2);
        let pkt1 = tokio::time::timeout(timeout, datagram.next())
            .await
            .expect("timed out waiting for first response")
            .expect("stream ended");
        let pkt2 = tokio::time::timeout(timeout, datagram.next())
            .await
            .expect("timed out waiting for second response")
            .expect("stream ended");

        let got: HashSet<SocksAddr> =
            [pkt1.src_addr, pkt2.src_addr].into_iter().collect();
        assert!(got.contains(&dst_a), "missing echo1.test src_addr");
        assert!(got.contains(&dst_b), "missing echo2.test src_addr");
    }

    #[tokio::test]
    async fn domain_is_resolved_once_per_ttl() {
        let mut resolver = MockClashResolver::new();
        resolver
            .expect_resolve_v4()
            .times(1)
            .returning(|_, _| Ok(vec![Ipv4Addr::LOCALHOST]));
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut datagram =
            PacketDatagram::new(DirectUdpIo::new(udp, Arc::new(resolver)));
        let echo_port = spawn_echo_server().await;
        let dst = SocksAddr::Domain("echo.test".to_owned(), echo_port);

        for _ in 0..3 {
            datagram
                .send(UdpPacket {
                    data: b"hi".to_vec(),
                    dst_addr: dst.clone(),
                    ..Default::default()
                })
                .await
                .unwrap();
            let pkt = tokio::time::timeout(Duration::from_secs(2), datagram.next())
                .await
                .expect("timed out")
                .expect("stream ended");
            assert_eq!(pkt.src_addr, dst);
        }
    }

    #[tokio::test]
    async fn replies_keep_an_active_endpoint_on_the_same_server()
    -> anyhow::Result<()> {
        let mut datagram = make_datagram().await;
        let peer = UdpSocket::bind("127.0.0.1:0").await?;
        let addr = peer.local_addr()?;
        let dst = SocksAddr::Domain("active.test".into(), addr.port());
        let packet = || UdpPacket {
            data: b"hello".to_vec(),
            dst_addr: dst.clone(),
            ..Default::default()
        };
        datagram.send(packet()).await?;
        let target = datagram.io.socket.local_addr()?;
        let before = Instant::now();
        let original = before + Duration::from_secs(2);
        datagram.io.resolved.insert(dst.clone(), (addr, original));
        let other_port = SocksAddr::Domain("active.test".into(), addr.port() ^ 1);
        assert!(matches!(
            datagram.io.prepare(UdpPacket {
                dst_addr: other_port,
                ..Default::default()
            })?,
            DirectOutgoing::Resolving { .. }
        ));

        // More sends alone must not keep an unreachable server pinned.
        datagram.send(packet()).await?;
        assert_eq!(datagram.io.resolved.peek(&dst), Some(&(addr, original)));

        peer.send_to(b"reply", target).await?;
        let reply = tokio::time::timeout(Duration::from_secs(1), datagram.next())
            .await?
            .ok_or_else(|| anyhow::anyhow!("datagram stream ended"))?;
        assert_eq!(reply.src_addr, dst);
        assert!(
            datagram
                .io
                .resolved
                .peek(&dst)
                .is_some_and(|mapping| is_current(
                    &datagram.io.ip_to_logical,
                    mapping,
                    original
                ))
        );
        assert!(
            matches!(datagram.io.prepare(packet())?, DirectOutgoing::Ready {dst, ..} if dst == addr)
        );

        // Once idle, the next send does a normal lookup.
        datagram.io.sweep(before + UDP_DOMAIN_MAP_TTL);
        assert!(matches!(
            datagram.io.prepare(packet())?,
            DirectOutgoing::Resolving { .. }
        ));
        Ok(())
    }

    #[tokio::test]
    async fn replies_renew_active_names_sharing_a_server() -> anyhow::Result<()> {
        let mut datagram = make_datagram().await;
        let peer = UdpSocket::bind("127.0.0.1:0").await?;
        let addr = peer.local_addr()?;
        let target = datagram.io.socket.local_addr()?;
        let names =
            ["a.test", "b.test"].map(|s| SocksAddr::Domain(s.into(), addr.port()));
        let now = Instant::now();
        for name in &names {
            datagram
                .send(UdpPacket {
                    dst_addr: name.clone(),
                    data: vec![1],
                    ..Default::default()
                })
                .await?;
            datagram
                .io
                .resolved
                .insert(name.clone(), (addr, now + Duration::from_secs(2)));
        }
        if let Some(then) =
            now.checked_sub(UDP_DOMAIN_MAP_TTL - Duration::from_secs(1))
        {
            let route = datagram
                .io
                .ip_to_logical
                .get_mut(&addr)
                .ok_or_else(|| anyhow::anyhow!("missing route"))?;
            route.active = then;
        }
        peer.send_to(b"reply", target).await?;
        let reply = tokio::time::timeout(Duration::from_secs(1), datagram.next())
            .await?
            .ok_or_else(|| anyhow::anyhow!("datagram stream ended"))?;
        assert_eq!(reply.src_addr, names[1]);
        let route = datagram
            .io
            .ip_to_logical
            .get_mut(&addr)
            .ok_or_else(|| anyhow::anyhow!("missing route"))?;
        assert!(route.active >= now);
        // No more sends. Both names survive the sweep and repeated replies
        // past the initial expiry, even if only one is used as the source.
        let start = route.active;
        for i in 1..=13 {
            route.received(start + Duration::from_secs(5 * i));
        }
        let later = start + Duration::from_secs(66);
        datagram.io.sweep(later);
        for name in &names {
            let mapping = datagram
                .io
                .resolved
                .peek(name)
                .ok_or_else(|| anyhow::anyhow!("lost mapping for {name}"))?;
            assert!(is_current(&datagram.io.ip_to_logical, mapping, later));
            assert!(!is_current(
                &datagram.io.ip_to_logical,
                mapping,
                later + UDP_REPLY_GRACE
            ));
        }
        // A new burst after a gap cannot resurrect either name.
        let late = later + UDP_REPLY_GRACE;
        let route = datagram
            .io
            .ip_to_logical
            .get_mut(&addr)
            .ok_or_else(|| anyhow::anyhow!("missing route"))?;
        route.received(late);
        for (_, mapping) in datagram.io.resolved.iter() {
            assert!(!is_current(&datagram.io.ip_to_logical, mapping, late));
        }
        Ok(())
    }

    #[tokio::test]
    async fn shared_replies_cannot_retain_unlimited_names() -> anyhow::Result<()> {
        let mut datagram = make_datagram().await;
        let io = &mut datagram.io;
        let now = Instant::now();
        let server = SocketAddr::from((Ipv4Addr::LOCALHOST, 443));
        let name = |i| SocksAddr::Domain(format!("{i}.test"), server.port());
        let mut route = ReplyRoute::new(name(0), now);
        route.received(now);
        io.ip_to_logical.insert(server, route);
        let mapping = (server, now + Duration::from_secs(1));
        for i in 0..MAX_DESTINATIONS {
            io.resolved.insert(name(i), mapping);
        }
        // Using one of the oldest aliases keeps it in the cache.
        let active = UdpPacket {
            dst_addr: name(0),
            ..Default::default()
        };
        assert!(matches!(io.prepare(active)?, DirectOutgoing::Ready { .. }));
        io.resolved.insert(name(MAX_DESTINATIONS), mapping);
        assert_eq!(io.resolved.len(), MAX_DESTINATIONS);
        assert!(!io.resolved.contains_key(&name(1)));
        let retained = io
            .resolved
            .peek(&name(0))
            .ok_or_else(|| anyhow::anyhow!("lost active alias"))?;
        assert!(is_current(
            &io.ip_to_logical,
            retained,
            now + Duration::from_secs(2)
        ));
        Ok(())
    }

    #[tokio::test]
    async fn prepare_sweeps_without_a_successful_send() {
        let mut datagram = make_datagram().await;
        let now = Instant::now();
        let Some(stale) = now.checked_sub(UDP_DOMAIN_MAP_TTL) else {
            return;
        };
        datagram.io.last_sweep = stale;
        let mapped = SocketAddr::from((Ipv4Addr::LOCALHOST.to_ipv6_mapped(), 53));
        datagram
            .io
            .resolved
            .insert(SocksAddr::Domain("old.test".into(), 53), (mapped, now));
        let pkt = UdpPacket {
            dst_addr: mapped.into(),
            ..Default::default()
        };
        assert!(
            matches!(datagram.io.prepare(pkt),Ok(DirectOutgoing::Ready {dst,..}) if dst.is_ipv4())
        );
        assert!(datagram.io.resolved.is_empty());
    }

    #[tokio::test]
    async fn late_reply_cannot_refresh_a_replacement_server() -> anyhow::Result<()> {
        let mut datagram = make_datagram().await;
        let peer = UdpSocket::bind("127.0.0.1:0").await?;
        let addr = peer.local_addr()?;
        let dst = SocksAddr::Domain("moved.test".into(), addr.port());
        let replacement = SocketAddr::from(([192, 0, 2, 1], addr.port()));
        let until = Instant::now() + Duration::from_secs(2);
        datagram
            .io
            .ip_to_logical
            .insert(addr, ReplyRoute::new(dst.clone(), Instant::now()));
        datagram
            .io
            .resolved
            .insert(dst.clone(), (replacement, until));
        peer.send_to(b"late", datagram.io.socket.local_addr()?)
            .await?;
        tokio::time::timeout(Duration::from_secs(1), datagram.next())
            .await?
            .ok_or_else(|| anyhow::anyhow!("datagram stream ended"))?;
        assert_eq!(datagram.io.resolved.peek(&dst), Some(&(replacement, until)));
        assert!(!is_current(
            &datagram.io.ip_to_logical,
            &(replacement, until),
            until
        ));
        Ok(())
    }

    /// A packet whose domain never resolves must be dropped, not retried on
    /// every subsequent `poll_ready`, so later packets still go out.
    #[tokio::test]
    async fn test_unresolvable_domain_does_not_block_sink() {
        let mut resolver = MockClashResolver::new();
        resolver
            .expect_resolve_v4()
            .returning(|_, _| Err(crate::app::dns::DnsError::NoNameserver));
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut datagram =
            PacketDatagram::new(DirectUdpIo::new(udp, Arc::new(resolver)));
        let echo_port = spawn_echo_server().await;

        let bad = SocksAddr::Domain("nx.test".to_owned(), echo_port);
        assert!(
            datagram
                .send(UdpPacket {
                    data: b"lost".to_vec(),
                    dst_addr: bad,
                    ..Default::default()
                })
                .await
                .is_err()
        );

        let good = SocksAddr::Ip((Ipv4Addr::LOCALHOST, echo_port).into());
        datagram
            .send(UdpPacket {
                data: b"ok".to_vec(),
                dst_addr: good.clone(),
                ..Default::default()
            })
            .await
            .expect("send to an IP must not be blocked by the failed domain");

        let pkt = tokio::time::timeout(Duration::from_secs(2), datagram.next())
            .await
            .expect("echo timed out")
            .expect("stream ended");
        assert_eq!(pkt.data, b"ok");
        assert_eq!(pkt.src_addr, good);
    }

    /// When DNS resolution fails, `poll_flush` must return an error and leave
    /// `Resolving` so that a subsequent `send` can start a fresh DNS query
    /// without panicking with "JoinHandle polled after completion".
    #[tokio::test]
    async fn test_dns_failure_does_not_panic_on_retry() {
        let mut resolver = MockClashResolver::new();
        // First call: resolution fails.
        // Second call (after retry): resolution succeeds.
        let mut call_count = 0u8;
        resolver.expect_resolve_v4().returning(move |_, _| {
            call_count += 1;
            if call_count == 1 {
                Err(crate::app::dns::DnsError::NoNameserver)
            } else {
                Ok(vec![Ipv4Addr::LOCALHOST])
            }
        });
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut datagram =
            PacketDatagram::new(DirectUdpIo::new(udp, Arc::new(resolver)));

        let echo_port = spawn_echo_server().await;
        let dst = SocksAddr::Domain("fail.test".to_owned(), echo_port);

        // First send: DNS fails — must return Err, not panic.
        let result = datagram
            .send(UdpPacket {
                data: b"hello".to_vec(),
                dst_addr: dst.clone(),
                ..Default::default()
            })
            .await;
        assert!(result.is_err(), "expected error on DNS failure");

        // Second send (same destination): DNS succeeds — must NOT panic.
        datagram
            .send(UdpPacket {
                data: b"hello again".to_vec(),
                dst_addr: dst.clone(),
                ..Default::default()
            })
            .await
            .expect("second send must succeed after DNS recovers");
    }
    /// inbound packets to the outbound socket and they are forwarded.
    /// The src_addr of an unsolicited packet falls back to the raw IP.
    #[tokio::test]
    async fn test_full_cone_unsolicited_inbound_accepted() {
        let echo_port = spawn_echo_server().await;
        let mut datagram = make_datagram().await;

        // Read the outbound port before moving `datagram` into the stream.
        let outbound_port = {
            let addr = datagram
                .io
                .socket
                .local_addr()
                .expect("local_addr must be available");
            addr.port()
        };

        // Establish a session to the echo server so ip_to_logical is populated.
        let dst = SocksAddr::Domain("echo.test".to_owned(), echo_port);
        datagram
            .send(UdpPacket {
                data: b"establish".to_vec(),
                dst_addr: dst.clone(),
                ..Default::default()
            })
            .await
            .unwrap();

        let pkt = tokio::time::timeout(Duration::from_secs(2), datagram.next())
            .await
            .expect("timed out")
            .expect("stream ended");
        assert_eq!(
            pkt.src_addr, dst,
            "echo response must restore domain src_addr"
        );

        // A third-party socket (absent from ip_to_logical) sends unsolicited.
        let third_party = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let third_party_addr = third_party.local_addr().unwrap();
        third_party
            .send_to(b"unsolicited", ("127.0.0.1", outbound_port))
            .await
            .unwrap();

        let pkt = tokio::time::timeout(Duration::from_secs(2), datagram.next())
            .await
            .expect("timed out waiting for unsolicited packet")
            .expect("stream ended");

        // Full-cone: the packet is delivered (not dropped).
        assert_eq!(pkt.data, b"unsolicited");
        // src_addr is the raw IP because the sender is not in ip_to_logical.
        assert_eq!(pkt.src_addr, SocksAddr::Ip(third_party_addr));
    }

    #[tokio::test]
    async fn expired_mapping_is_not_used_before_sweep() {
        let mut datagram = make_datagram().await;
        let outbound = datagram.io.socket.local_addr().unwrap();
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer_addr = peer.local_addr().unwrap();
        // `Instant` can't go below boot time on some platforms (Windows).
        let Some(stale) =
            Instant::now().checked_sub(UDP_DOMAIN_MAP_TTL + Duration::from_secs(1))
        else {
            return;
        };
        datagram.io.ip_to_logical.insert(
            peer_addr,
            ReplyRoute::new(SocksAddr::Domain("old.test".to_owned(), 53), stale),
        );

        peer.send_to(b"late", outbound).await.unwrap();
        let pkt = tokio::time::timeout(Duration::from_secs(2), datagram.next())
            .await
            .expect("timed out")
            .expect("stream ended");
        assert_eq!(pkt.src_addr, SocksAddr::Ip(peer_addr));
    }
}
