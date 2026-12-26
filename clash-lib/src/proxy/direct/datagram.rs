use crate::{
    app::dns::ThreadSafeDNSResolver,
    common::errors::ProxyError,
    proxy::{
        datagram::{PacketIo, UdpPacket, check_sent},
        utils::ToCanonical,
    },
    session::{ConnectDiagnostics, ConnectStageName, SocksAddr},
};
use hashlink::LinkedHashMap;
use std::{
    collections::HashMap,
    future::Future,
    io,
    net::{IpAddr, SocketAddr, SocketAddrV6},
    pin::Pin,
    task::{Context, Poll, ready},
    time::{Duration, Instant},
};
use tokio::{io::ReadBuf, net::UdpSocket, task::JoinHandle};

const MAX_NAMES_PER_SERVER: usize = 256;
const UDP_DOMAIN_MAP_TTL: Duration = Duration::from_secs(60);
/// How long a reply keeps names that are past their TTL on the server: a 30 s
/// keepalive interval plus some scheduling jitter.
const REPLY_GRACE: Duration = Duration::from_secs(35);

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
    // Expires a TTL after a send, or a TTL + REPLY_GRACE after a reply, so more
    // than a TTL left means that the server replied within REPLY_GRACE.
    ip_to_logical: HashMap<SocketAddr, (SocksAddr, Instant)>,
    /// Domain endpoint → (server, resolution time), least recently sent first.
    resolved: LinkedHashMap<SocksAddr, (SocketAddr, Instant)>,
    last_sweep: Instant,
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
            ip_to_logical: HashMap::new(),
            resolved: LinkedHashMap::new(),
            last_sweep: Instant::now(),
        }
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
        let sweep = now.duration_since(self.last_sweep) >= UDP_DOMAIN_MAP_TTL;
        if sweep {
            self.last_sweep = now;
            self.ip_to_logical.retain(|_, (_, expires)| *expires > now);
        }
        // A name stays on its server for a TTL, then while the server replies.
        let usable = |(server, at): &(SocketAddr, Instant)| {
            now.duration_since(*at) < UDP_DOMAIN_MAP_TTL
                || self
                    .ip_to_logical
                    .get(server)
                    .is_some_and(|(_, expires)| *expires > now + UDP_DOMAIN_MAP_TTL)
        };
        if sweep {
            self.resolved.retain(|_, entry| usable(entry));
        }
        Ok(match &pkt.dst_addr {
            SocksAddr::Ip(addr) => DirectOutgoing::Ready {
                dst: addr.to_canonical(),
                pkt,
            },
            SocksAddr::Domain(domain, port) => {
                match self.resolved.to_back(&pkt.dst_addr).copied().filter(usable) {
                    Some((dst, _)) => DirectOutgoing::Ready { dst, pkt },
                    None => DirectOutgoing::Resolving {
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
            self.resolved
                .insert(pkt.dst_addr.clone(), (dst, Instant::now()));
            // A server that keeps replying must not keep unlimited names.
            if self.resolved.len() > MAX_NAMES_PER_SERVER {
                let excess = self
                    .resolved
                    .iter()
                    .rev()
                    .filter(|(_, (server, _))| *server == dst)
                    .nth(MAX_NAMES_PER_SERVER)
                    .map(|(name, _)| name.clone());
                if let Some(name) = excess {
                    self.resolved.remove(&name);
                }
            }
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

        let mut expires = Instant::now() + UDP_DOMAIN_MAP_TTL;
        if let Some((_, current)) = self.ip_to_logical.get(&dst) {
            expires = expires.max(*current);
        }
        self.ip_to_logical
            .insert(dst, (std::mem::take(&mut pkt.dst_addr), expires));
        Poll::Ready(check_sent(n, pkt.data.len()))
    }

    fn poll_recv(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<UdpPacket>> {
        let mut buf = ReadBuf::new(&mut self.recv_buf);
        // Dual-stack sockets report IPv4 senders as ::ffff:x.x.x.x;
        // canonicalize so ip_to_logical lookups match.
        let src = ready!(self.socket.poll_recv_from(cx, &mut buf))?.to_canonical();
        let now = Instant::now();
        let src_addr = match self.ip_to_logical.get_mut(&src) {
            Some((logical, expires)) if *expires > now => {
                if *expires <= now + UDP_DOMAIN_MAP_TTL {
                    // The first reply after a gap must not revive names that
                    // have already expired.
                    self.resolved.retain(|_, (server, at)| {
                        *server != src || at.elapsed() < UDP_DOMAIN_MAP_TTL
                    });
                }
                *expires = now + UDP_DOMAIN_MAP_TTL + REPLY_GRACE;
                logical.clone()
            }
            _ => src.into(),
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
    use anyhow::Context as _;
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

    fn packet(dst: &SocksAddr) -> UdpPacket {
        UdpPacket {
            data: b"hello".to_vec(),
            dst_addr: dst.clone(),
            ..Default::default()
        }
    }

    async fn bind_peer() -> io::Result<(UdpSocket, SocketAddr)> {
        let peer = UdpSocket::bind("127.0.0.1:0").await?;
        let addr = peer.local_addr()?;
        Ok((peer, addr))
    }

    /// Whether `dst` uses cached `server`, or needs DNS if `None`. Errors are
    /// false.
    fn cached_as(
        io: &mut DirectUdpIo,
        dst: &SocksAddr,
        server: Option<SocketAddr>,
    ) -> bool {
        io.prepare(packet(dst)).is_ok_and(|out| match out {
            DirectOutgoing::Ready { dst, .. } => server == Some(dst),
            DirectOutgoing::Resolving { .. } => server.is_none(),
        })
    }

    /// Deliver one reply from `peer` and return its logical source.
    async fn reply(
        peer: &UdpSocket,
        datagram: &mut PacketDatagram<DirectUdpIo>,
    ) -> anyhow::Result<SocksAddr> {
        peer.send_to(b"reply", datagram.io.socket.local_addr()?)
            .await?;
        let pkt = tokio::time::timeout(Duration::from_secs(2), datagram.next())
            .await?
            .context("datagram stream ended")?;
        Ok(pkt.src_addr)
    }

    #[tokio::test]
    async fn only_continuing_replies_keep_names_on_a_server() -> anyhow::Result<()> {
        let start = Instant::now();
        // `Instant` can't go below boot time on some platforms (Windows).
        let Some(expired) = start.checked_sub(UDP_DOMAIN_MAP_TTL) else {
            return Ok(());
        };
        let mut datagram = make_datagram().await;
        let (peer, addr) = bind_peer().await?;
        let names =
            ["a.test", "b.test"].map(|s| SocksAddr::Domain(s.into(), addr.port()));
        let renewed = start + UDP_DOMAIN_MAP_TTL + REPLY_GRACE;

        // A reply one keepalive ago keeps every name on the server past its
        // TTL. Sends alone don't, and a reply after the grace revives nothing.
        let keepalive = Duration::from_secs(30);
        for (route_ttl, server) in [
            (UDP_DOMAIN_MAP_TTL + REPLY_GRACE - keepalive, Some(addr)),
            (UDP_DOMAIN_MAP_TTL, None),
        ] {
            let route = (names[1].clone(), start + route_ttl);
            datagram.io.ip_to_logical.insert(addr, route);
            for name in &names {
                datagram.send(packet(name)).await?;
                datagram.io.resolved.insert(name.clone(), (addr, expired));
            }
            for name in &names {
                assert!(cached_as(&mut datagram.io, name, server));
            }
            assert_eq!(reply(&peer, &mut datagram).await?, names[1]);
            for name in &names {
                assert!(cached_as(&mut datagram.io, name, server));
            }
            let route = datagram.io.ip_to_logical.get(&addr);
            assert!(route.is_some_and(|(_, expires)| *expires >= renewed));
        }

        // Replies don't cover another port or a replacement server.
        let other_port = SocketAddr::new(addr.ip(), addr.port() ^ 1);
        let replacement = SocketAddr::from(([192, 0, 2, 1], addr.port()));
        for server in [other_port, replacement] {
            let name = SocksAddr::Domain("a.test".into(), server.port());
            datagram.io.resolved.insert(name.clone(), (server, expired));
            assert!(cached_as(&mut datagram.io, &name, None));
        }
        Ok(())
    }

    #[tokio::test]
    async fn resolved_names_are_bounded() -> anyhow::Result<()> {
        let mut datagram = make_datagram().await;
        let (peer, server) = bind_peer().await?;
        let name = |i| SocksAddr::Domain(format!("{i}.test"), server.port());
        let now = Instant::now();
        // The names share a replying server with an IP destination.
        datagram.send(packet(&server.into())).await?;
        assert_eq!(reply(&peer, &mut datagram).await?, SocksAddr::Ip(server));
        for i in 0..MAX_NAMES_PER_SERVER {
            datagram.io.resolved.insert(name(i), (server, now));
        }
        let other = SocketAddr::from(([192, 0, 2, 1], server.port()));
        datagram.io.resolved.insert(name(3), (other, now));
        // Using the oldest name keeps it in the cache.
        assert!(cached_as(&mut datagram.io, &name(0), Some(server)));
        // The first new name fits, as name 3 is now on the other server. The
        // second one is over this server's limit.
        for added in [MAX_NAMES_PER_SERVER, MAX_NAMES_PER_SERVER + 1] {
            datagram.send(packet(&name(added))).await?;
            assert_eq!(datagram.io.resolved.len(), MAX_NAMES_PER_SERVER + 1);
        }
        // Only this server's least recently sent name is gone.
        for (i, cached) in [
            (0, Some(server)),
            (1, None),
            (2, Some(server)),
            (3, Some(other)),
        ] {
            assert!(cached_as(&mut datagram.io, &name(i), cached));
        }
        Ok(())
    }

    #[tokio::test]
    async fn new_server_does_not_displace_256_replying_ones() -> anyhow::Result<()> {
        let mut datagram = make_datagram().await;
        let (oldest, oldest_addr) = bind_peer().await?;
        let (new, new_addr) = bind_peer().await?;
        let oldest_name = SocksAddr::Domain("a.test".into(), oldest_addr.port());
        let new_name = SocksAddr::Domain("a.test".into(), new_addr.port());
        datagram.send(packet(&oldest_name)).await?;
        assert_eq!(reply(&oldest, &mut datagram).await?, oldest_name);

        // The state a send and a reply leave for 255 more servers.
        let now = Instant::now();
        for i in 1..=255u8 {
            let server = SocketAddr::from(([192, 0, 2, i], 443));
            let name = SocksAddr::Domain(format!("{i}.test"), 443);
            let route = (name.clone(), now + UDP_DOMAIN_MAP_TTL + REPLY_GRACE);
            datagram.io.resolved.insert(name, (server, now));
            datagram.io.ip_to_logical.insert(server, route);
        }

        datagram.send(packet(&new_name)).await?;
        assert!(cached_as(&mut datagram.io, &oldest_name, Some(oldest_addr)));
        for (peer, name) in [(oldest, oldest_name), (new, new_name)] {
            assert_eq!(reply(&peer, &mut datagram).await?, name);
        }
        Ok(())
    }

    #[tokio::test]
    async fn sweep_drops_expired_routes_and_names() -> anyhow::Result<()> {
        // `Instant` can't go below boot time on some platforms (Windows).
        let Some(expired) = Instant::now().checked_sub(UDP_DOMAIN_MAP_TTL) else {
            return Ok(());
        };
        let mut datagram = make_datagram().await;
        let (peer, addr) = bind_peer().await?;
        let replying = SocksAddr::Domain("a.test".into(), addr.port());
        datagram.send(packet(&replying)).await?;
        assert_eq!(reply(&peer, &mut datagram).await?, replying);
        // DNS succeeds, but the packet is too large to send.
        let unsent = SocksAddr::Domain("b.test".into(), addr.port() ^ 1);
        let oversized = UdpPacket {
            data: vec![0; 65536],
            ..packet(&unsent)
        };
        assert!(datagram.send(oversized).await.is_err());
        assert!(datagram.io.resolved.contains_key(&unsent));

        for (_, at) in datagram.io.resolved.values_mut() {
            *at = expired;
        }
        let silent = SocketAddr::from(([192, 0, 2, 1], 443));
        datagram
            .io
            .ip_to_logical
            .insert(silent, (silent.into(), expired));
        datagram.io.last_sweep = expired;
        assert!(cached_as(&mut datagram.io, &replying, Some(addr)));
        assert_eq!(datagram.io.resolved.len(), 1);
        assert_eq!(datagram.io.ip_to_logical.len(), 1);
        Ok(())
    }

    #[tokio::test]
    async fn mapped_ip_destination_is_canonicalized() {
        let mut datagram = make_datagram().await;
        let mapped = SocketAddr::from((Ipv4Addr::LOCALHOST.to_ipv6_mapped(), 53));
        let canonical = SocketAddr::from((Ipv4Addr::LOCALHOST, 53));
        assert!(cached_as(&mut datagram.io, &mapped.into(), Some(canonical)));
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
            (SocksAddr::Domain("old.test".to_owned(), 53), stale),
        );

        peer.send_to(b"late", outbound).await.unwrap();
        let pkt = tokio::time::timeout(Duration::from_secs(2), datagram.next())
            .await
            .expect("timed out")
            .expect("stream ended");
        assert_eq!(pkt.src_addr, SocksAddr::Ip(peer_addr));
    }
}
