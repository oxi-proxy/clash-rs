use crate::{
    app::{
        dns::{ThreadSafeDNSResolver, parse_ip_literal},
        net::OutboundInterface,
    },
    common::{errors::ProxyError, socket_mark::SocketMark},
    proxy::{
        datagram::{PacketIo, UdpPacket, check_sent},
        utils::{ToCanonical, new_udp_socket_blocking},
    },
    session::{ConnectDiagnostics, ConnectStageName, Session, SocksAddr},
};
use futures::{StreamExt, stream::FuturesUnordered, task::AtomicWaker};
use hashlink::LinkedHashMap;
use std::{
    collections::{HashMap, HashSet, VecDeque},
    future::Future,
    io,
    net::{IpAddr, SocketAddr, SocketAddrV6},
    pin::Pin,
    task::{Context, Poll, ready},
    time::{Duration, Instant},
};
use tokio::{io::ReadBuf, net::UdpSocket};
use tokio_util::task::AbortOnDropHandle;
use tracing::{debug, warn};

const MAX_NAMES_PER_SERVER: usize = 256;
const UDP_DOMAIN_MAP_TTL: Duration = Duration::from_secs(60);
/// How long a reply keeps names that are past their TTL on the server: a 30 s
/// keepalive interval plus some scheduling jitter.
const REPLY_GRACE: Duration = Duration::from_secs(35);
/// The packets of the name wait for this lookup, so it gets less time than the
/// first one.
const OTHER_FAMILY_DNS_TIMEOUT: Duration = Duration::from_secs(2);
/// Packets that may wait for DNS, in total and for one name. More are dropped.
const MAX_WAITING: usize = 256;
const MAX_WAITING_PER_NAME: usize = 32;

/// Sockets one client may have for names that share a server.
const MAX_SOCKETS: usize = 16;
/// STUN requests to a shared server that may await a response.
const MAX_STUN_REQUESTS: usize = 64;

/// A spawned lookup of a name. `Sync`, as the datagram has to be.
type Lookup =
    Pin<Box<dyn Future<Output = (SocksAddr, io::Result<SocketAddr>)> + Send + Sync>>;

/// The packets for a name without a known server. They leave the sink at once,
/// so that a lookup holds up neither other destinations nor replies.
///
/// ```text
/// looking up ──found──▶ server ──all sent──▶ (gone)
///     │  ▲                │
///     │  └─other family───┘ first packet unreachable
///     └──dns error──▶ (dropped)
/// ```
#[derive(Default)]
struct Waiting {
    /// Oldest first.
    packets: VecDeque<UdpPacket>,
    /// The server that was found, until all packets are sent.
    server: Option<SocketAddr>,
    /// The other address family was not tried yet, and nothing was sent.
    first: bool,
    /// Why the first server failed, while the other family is looked up.
    failed: Option<io::Error>,
}

struct MappedSocket {
    socket: UdpSocket,
    // real upstream IP → dst_addr of the most recent outgoing packet to that
    // IP; used in poll_recv to translate src_addr back to dst_addr.
    // Expires a TTL after a send, or a TTL + REPLY_GRACE after a reply, so more
    // than a TTL left means that the server replied within REPLY_GRACE.
    ip_to_logical: HashMap<SocketAddr, (SocksAddr, Instant)>,
}

impl MappedSocket {
    fn new(socket: UdpSocket) -> Self {
        Self {
            socket,
            ip_to_logical: HashMap::new(),
        }
    }

    /// Where the packets to `server` are from, as the client knows it.
    fn logical(&self, server: &SocketAddr, now: Instant) -> Option<&SocksAddr> {
        self.ip_to_logical
            .get(server)
            .filter(|(_, expires)| *expires > now)
            .map(|(logical, _)| logical)
    }

    /// Whether `server` replied within REPLY_GRACE.
    fn replies(&self, server: &SocketAddr, now: Instant) -> bool {
        self.ip_to_logical
            .get(server)
            .is_some_and(|(_, expires)| *expires > now + UDP_DOMAIN_MAP_TTL)
    }
}

/// How to open one more socket like the first one.
struct SocketOptions {
    iface: Option<OutboundInterface>,
    so_mark: Option<SocketMark>,
}

/// Plain UDP for the DIRECT outbound.
///
/// Every destination shares the first socket, so that peers see one source
/// port. A reply only has the address of its server, so two fake IPs whose
/// names are on one server can't share it: the later name gets another socket.
/// STUN has to see the port of the first one, and is told apart by transaction.
///
/// Packets that wait for DNS are sent while receiving, so the stream has to be
/// polled.
pub(crate) struct DirectUdpIo {
    sockets: Vec<MappedSocket>,
    /// `None` if there is only the first socket.
    options: Option<SocketOptions>,
    /// The socket to receive from first, so that none starves.
    next_recv: usize,
    /// Transactions with a server that another name uses.
    stun_requests: LinkedHashMap<[u8; 12], SocksAddr>,
    /// Names that got STUN. All their packets stay on the first socket, as TURN
    /// needs.
    stun_names: HashSet<SocksAddr>,
    resolver: ThreadSafeDNSResolver,
    diagnostics: ConnectDiagnostics,
    /// The socket is AF_INET6 (dual-stack): IPv4 destinations need mapping.
    is_ipv6: bool,
    recv_buf: Vec<u8>,
    /// Domain endpoint → (server, resolution time), least recently sent first.
    resolved: LinkedHashMap<SocksAddr, (SocketAddr, Instant)>,
    last_sweep: Instant,
    waiting: HashMap<SocksAddr, Waiting>,
    lookups: FuturesUnordered<Lookup>,
    /// Names in `waiting` whose server was found.
    found: VecDeque<SocksAddr>,
    /// The task that receives, which also drives `lookups`.
    receiver: AtomicWaker,
}

impl DirectUdpIo {
    pub fn new(socket: UdpSocket, resolver: ThreadSafeDNSResolver) -> Self {
        Self::with_options(socket, resolver, ConnectDiagnostics::default(), None)
    }

    /// For a client's packets. `iface` is the one that `socket` is bound to.
    pub fn for_session(
        socket: UdpSocket,
        resolver: ThreadSafeDNSResolver,
        sess: &Session,
        iface: Option<&OutboundInterface>,
    ) -> Self {
        let options = SocketOptions {
            iface: iface.cloned(),
            so_mark: sess.so_mark,
        };
        let diagnostics = sess.connect_diagnostics.clone();
        Self::with_options(socket, resolver, diagnostics, Some(options))
    }

    fn with_options(
        socket: UdpSocket,
        resolver: ThreadSafeDNSResolver,
        diagnostics: ConnectDiagnostics,
        options: Option<SocketOptions>,
    ) -> Self {
        let is_ipv6 = socket.local_addr().is_ok_and(|a| a.is_ipv6());
        Self {
            sockets: vec![MappedSocket::new(socket)],
            options,
            next_recv: 0,
            stun_requests: LinkedHashMap::new(),
            stun_names: HashSet::new(),
            resolver,
            diagnostics,
            is_ipv6,
            recv_buf: vec![0u8; 65535],
            resolved: LinkedHashMap::new(),
            last_sweep: Instant::now(),
            waiting: HashMap::new(),
            lookups: FuturesUnordered::new(),
            found: VecDeque::new(),
            receiver: AtomicWaker::new(),
        }
    }

    /// Looks up a server, of the other address family than `failed` if set.
    fn look_up(&self, name: SocksAddr, failed: Option<SocketAddr>) {
        let (domain, port) = (name.host(), name.port());
        let is_ipv6 = self.is_ipv6;
        let resolver = self.resolver.clone();
        let diagnostics = self.diagnostics.clone();
        let task = AbortOnDropHandle::new(tokio::spawn(async move {
            let started = Instant::now();
            let result = async {
                let lookup = async {
                    match failed {
                        None if is_ipv6 => resolver.resolve(&domain, false).await,
                        // An IPv4-mapped address would be IPv4 again.
                        Some(SocketAddr::V4(_)) => {
                            resolver.resolve_v6(&domain, false).await.map(|ips| {
                                ips.into_iter()
                                    .find(|ip| ip.to_ipv4_mapped().is_none())
                                    .map(IpAddr::V6)
                            })
                        }
                        _ => resolver
                            .resolve_v4(&domain, false)
                            .await
                            .map(|ips| ips.first().copied().map(IpAddr::V4)),
                    }
                };
                let ip = if failed.is_some() {
                    tokio::time::timeout(OTHER_FAMILY_DNS_TIMEOUT, lookup).await??
                } else {
                    lookup.await?
                };
                match ip {
                    Some(ip) => Ok(SocketAddr::from((ip, port)).to_canonical()),
                    None => Err(ProxyError::Resolve(domain.clone()).into()),
                }
            }
            .await;
            // The other family is optional: without it, the send error is the
            // failure, not DNS.
            if failed.is_none() || result.is_ok() {
                diagnostics.record(
                    ConnectStageName::DestinationDns,
                    started,
                    &result,
                );
            }
            result
        }));
        self.lookups.push(Box::pin(async move {
            let result = task.await.unwrap_or_else(|e| Err(io::Error::other(e)));
            (name, result)
        }));
        self.receiver.wake();
    }

    fn cache_server(&mut self, name: SocksAddr, server: SocketAddr) {
        self.resolved.insert(name, (server, Instant::now()));
        // A server that keeps replying must not keep unlimited names.
        if self.resolved.len() > MAX_NAMES_PER_SERVER {
            let excess = self
                .resolved
                .iter()
                .rev()
                .filter(|(_, (other, _))| *other == server)
                .nth(MAX_NAMES_PER_SERVER)
                .map(|(name, _)| name.clone());
            if let Some(name) = excess {
                self.resolved.remove(&name);
            }
        }
    }

    /// Whether `name` should move to the other address family, because its
    /// first server `dst` is unreachable.
    ///
    /// A server that recently took a packet is kept: a flow may be using it.
    fn try_other_family(
        &self,
        name: &SocksAddr,
        dst: SocketAddr,
        error: &io::Error,
    ) -> bool {
        self.is_ipv6
            && matches!(
                error.kind(),
                io::ErrorKind::NetworkUnreachable
                    | io::ErrorKind::HostUnreachable
                    | io::ErrorKind::AddrNotAvailable
            )
            && parse_ip_literal(&name.host()).is_none()
            && self
                .sockets
                .iter()
                .all(|s| s.logical(&dst, Instant::now()).is_none())
    }

    /// Queues `pkt` until its name is looked up.
    fn wait_for_dns(&mut self, pkt: UdpPacket) {
        let total: usize = self.waiting.values().map(|w| w.packets.len()).sum();
        let name = &pkt.dst_addr;
        let queued = self.waiting.get(name).map(|w| w.packets.len());
        if total >= MAX_WAITING || queued >= Some(MAX_WAITING_PER_NAME) {
            debug!("too many udp packets wait for dns, dropping one to {name}");
            return;
        }
        if queued.is_none() {
            self.look_up(name.clone(), None);
        }
        let waiting = self.waiting.entry(name.clone()).or_default();
        waiting.packets.push_back(pkt);
    }

    /// Takes the results of lookups and sends the packets that waited for them.
    fn poll_waiting(&mut self, cx: &mut Context<'_>) {
        self.receiver.register(cx.waker());
        while let Poll::Ready(Some((name, result))) =
            self.lookups.poll_next_unpin(cx)
        {
            let Some(waiting) = self.waiting.get_mut(&name) else {
                continue;
            };
            let failed = waiting.failed.take();
            match result {
                Ok(server) => {
                    waiting.server = Some(server);
                    waiting.first = failed.is_none();
                    // Cached even if unreachable, so that later packets fail at
                    // once instead of waiting for DNS.
                    if waiting.first {
                        self.cache_server(name.clone(), server);
                    }
                    self.found.push_back(name);
                }
                Err(e) => {
                    let e = failed.unwrap_or(e);
                    warn!("dropping udp packets to {name}: {e}");
                    self.waiting.remove(&name);
                }
            }
        }
        while let Some(name) = self.found.pop_front() {
            let Some(mut waiting) = self.waiting.remove(&name) else {
                continue;
            };
            let sent = self.poll_send_waiting(cx, &name, &mut waiting);
            if !waiting.packets.is_empty() {
                self.waiting.insert(name.clone(), waiting);
            }
            if sent.is_pending() {
                self.found.push_front(name);
                return;
            }
        }
    }

    /// Ready with packets left if they wait for another lookup.
    fn poll_send_waiting(
        &mut self,
        cx: &mut Context<'_>,
        name: &SocksAddr,
        waiting: &mut Waiting,
    ) -> Poll<()> {
        while let Some(server) = waiting.server
            && let Some(pkt) = waiting.packets.front_mut()
        {
            if let Err(e) = ready!(self.poll_send_to(cx, pkt, server)) {
                if waiting.first && self.try_other_family(name, server, &e) {
                    self.look_up_other_family(name, server, waiting, e);
                    break;
                }
                warn!("failed to send udp packet to {name}: {e}");
            }
            waiting.first = false;
            waiting.packets.pop_front();
        }
        Poll::Ready(())
    }

    fn look_up_other_family(
        &self,
        name: &SocksAddr,
        server: SocketAddr,
        waiting: &mut Waiting,
        error: io::Error,
    ) {
        waiting.server = None;
        waiting.failed = Some(error);
        self.look_up(name.clone(), Some(server));
    }

    /// The socket for `pkt`, and whether replies from `dst` are from its name.
    fn socket_for(&mut self, pkt: &UdpPacket, dst: &SocketAddr) -> (usize, bool) {
        let name = &pkt.dst_addr;
        if !name.is_domain() {
            return (0, true);
        }
        let now = Instant::now();
        let is_free = |socket: &MappedSocket| {
            socket
                .logical(dst, now)
                .is_none_or(|other| other == name || !other.is_domain())
        };
        if let Some(transaction) = stun_transaction(&pkt.data) {
            if self.stun_names.len() < MAX_NAMES_PER_SERVER {
                self.stun_names.insert(name.clone());
            }
            let is_free = is_free(&self.sockets[0]);
            if !is_free {
                self.stun_requests.insert(transaction, name.clone());
                if self.stun_requests.len() > MAX_STUN_REQUESTS {
                    self.stun_requests.pop_front();
                }
            }
            return (0, is_free);
        }
        if self.sockets.len() == 1 && is_free(&self.sockets[0])
            || self.stun_names.contains(name)
        {
            return (0, true);
        }
        let known = self
            .sockets
            .iter()
            .position(|socket| socket.logical(dst, now) == Some(name));
        if let Some(index) = known.or_else(|| self.sockets.iter().position(is_free))
        {
            return (index, true);
        }
        // Without fake IPs, two names may just be what the reverse cache has
        // for one IP of the client.
        if self.sockets.len() < MAX_SOCKETS
            && let Some(options) = &self.options
            && self.resolver.fake_ip_enabled()
        {
            let socket = new_udp_socket_blocking(
                None,
                options.iface.as_ref(),
                options.so_mark,
                None,
            )
            .and_then(UdpSocket::from_std);
            match socket {
                Ok(socket) => {
                    self.sockets.push(MappedSocket::new(socket));
                    self.receiver.wake();
                    return (self.sockets.len() - 1, true);
                }
                Err(e) => debug!("no udp socket of its own for {name}: {e}"),
            }
        }
        (0, true)
    }

    /// Takes the address of `pkt` once it is sent.
    fn poll_send_to(
        &mut self,
        cx: &mut Context<'_>,
        pkt: &mut UdpPacket,
        dst: SocketAddr,
    ) -> Poll<io::Result<()>> {
        // A dual-stack AF_INET6 socket needs IPv4 destinations as
        // IPv4-mapped addresses, or sendto fails with EINVAL.
        let send_dst =
            match dst {
                SocketAddr::V4(v4) if self.is_ipv6 => SocketAddr::V6(
                    SocketAddrV6::new(v4.ip().to_ipv6_mapped(), v4.port(), 0, 0),
                ),
                _ => dst,
            };
        let (index, attribute) = self.socket_for(pkt, &dst);
        let socket = &self.sockets[index].socket;
        let n = ready!(socket.poll_send_to(cx, &pkt.data, send_dst))?;

        // The other family replaces the first server only once it works. If
        // both fail, the name recovers together with its first server.
        if self
            .resolved
            .get(&pkt.dst_addr)
            .is_some_and(|(server, _)| *server != dst)
        {
            self.cache_server(pkt.dst_addr.clone(), dst);
        }
        if attribute {
            let routes = &mut self.sockets[index].ip_to_logical;
            let mut expires = Instant::now() + UDP_DOMAIN_MAP_TTL;
            if let Some((_, current)) = routes.get(&dst) {
                expires = expires.max(*current);
            }
            routes.insert(dst, (std::mem::take(&mut pkt.dst_addr), expires));
        }
        Poll::Ready(check_sent(n, pkt.data.len()))
    }
}

impl PacketIo for DirectUdpIo {
    /// The packet and its server, or `None` if it waits for DNS.
    type Outgoing = Option<(UdpPacket, SocketAddr)>;

    fn prepare(&mut self, pkt: UdpPacket) -> io::Result<Self::Outgoing> {
        let now = Instant::now();
        let sweep = now.duration_since(self.last_sweep) >= UDP_DOMAIN_MAP_TTL;
        if sweep {
            self.last_sweep = now;
            for socket in &mut self.sockets {
                socket
                    .ip_to_logical
                    .retain(|_, (_, expires)| *expires > now);
            }
            let mut first = true;
            self.sockets.retain(|socket| {
                std::mem::take(&mut first) || !socket.ip_to_logical.is_empty()
            });
        }
        // A name stays on its server for a TTL, then while the server replies.
        let usable = |(server, at): &(SocketAddr, Instant)| {
            now.duration_since(*at) < UDP_DOMAIN_MAP_TTL
                || self.sockets.iter().any(|s| s.replies(server, now))
        };
        if sweep {
            self.resolved.retain(|_, entry| usable(entry));
        }
        let server = match &pkt.dst_addr {
            SocksAddr::Ip(addr) => Some(addr.to_canonical()),
            // Stays behind the packets that wait already.
            name if self.waiting.contains_key(name) => None,
            name => self
                .resolved
                .to_back(name)
                .copied()
                .filter(usable)
                .map(|(server, _)| server),
        };
        Ok(match server {
            Some(server) => Some((pkt, server)),
            None => {
                self.wait_for_dns(pkt);
                None
            }
        })
    }

    fn poll_send(
        &mut self,
        cx: &mut Context<'_>,
        out: &mut Self::Outgoing,
    ) -> Poll<io::Result<()>> {
        match out {
            Some((pkt, server)) => self.poll_send_to(cx, pkt, *server),
            None => Poll::Ready(Ok(())),
        }
    }

    fn poll_recv(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<UdpPacket>> {
        self.poll_waiting(cx);
        let count = self.sockets.len();
        let received = (0..count).find_map(|i| {
            let index = (self.next_recv + i) % count;
            let mut buf = ReadBuf::new(&mut self.recv_buf);
            match self.sockets[index].socket.poll_recv_from(cx, &mut buf) {
                Poll::Ready(result) => {
                    Some((index, result.map(|src| (src, buf.filled().len()))))
                }
                Poll::Pending => None,
            }
        });
        let Some((index, result)) = received else {
            return Poll::Pending;
        };
        self.next_recv = index + 1;
        let (src, len) = result?;
        let data = &self.recv_buf[..len];
        // Dual-stack sockets report IPv4 senders as ::ffff:x.x.x.x;
        // canonicalize so ip_to_logical lookups match.
        let src = src.to_canonical();
        let now = Instant::now();
        let replies = self.sockets.iter().any(|s| s.replies(&src, now));
        let src_addr = match self.sockets[index].ip_to_logical.get_mut(&src) {
            Some((logical, expires)) if *expires > now => {
                if !replies {
                    // The first reply after a gap must not revive names that
                    // have already expired.
                    self.resolved.retain(|_, (server, at)| {
                        *server != src || at.elapsed() < UDP_DOMAIN_MAP_TTL
                    });
                }
                *expires = now + UDP_DOMAIN_MAP_TTL + REPLY_GRACE;
                let requests = Some(&self.stun_requests).filter(|r| !r.is_empty());
                requests
                    .filter(|_| index == 0)
                    .and_then(|requests| requests.get(&stun_transaction(data)?))
                    .unwrap_or(logical)
                    .clone()
            }
            _ => src.into(),
        };
        Poll::Ready(Ok(UdpPacket {
            data: data.to_vec(),
            src_addr,
            dst_addr: SocksAddr::any_ipv4(),
            ..Default::default()
        }))
    }
}

/// The transaction of a STUN message (RFC 8489 section 5).
fn stun_transaction(data: &[u8]) -> Option<[u8; 12]> {
    let [kind, _, high, low, 0x21, 0x12, 0xa4, 0x42, rest @ ..] = data else {
        return None;
    };
    let (transaction, attributes) = rest.split_first_chunk()?;
    let len = usize::from(u16::from_be_bytes([*high, *low]));
    (*kind < 0x40 && len % 4 == 0 && attributes.len() == len).then_some(*transaction)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        app::dns::MockClashResolver,
        proxy::{datagram::PacketDatagram, utils::new_udp_socket},
    };
    use anyhow::Context as _;
    use futures::{SinkExt, StreamExt};
    use std::{
        net::{Ipv4Addr, Ipv6Addr},
        sync::Arc,
        time::Duration,
    };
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
        let cached = io.prepare(packet(dst));
        io.waiting.clear();
        cached.is_ok_and(|out| out.map(|(_, server)| server) == server)
    }

    /// Deliver one reply from `peer` and return its logical source.
    async fn reply(
        peer: &UdpSocket,
        datagram: &mut PacketDatagram<DirectUdpIo>,
    ) -> anyhow::Result<SocksAddr> {
        peer.send_to(b"reply", datagram.io.sockets[0].socket.local_addr()?)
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
            datagram.io.sockets[0].ip_to_logical.insert(addr, route);
            for name in &names {
                send_now(&mut datagram, packet(name)).await?;
                datagram.io.resolved.insert(name.clone(), (addr, expired));
            }
            for name in &names {
                assert!(cached_as(&mut datagram.io, name, server));
            }
            assert_eq!(reply(&peer, &mut datagram).await?, names[1]);
            for name in &names {
                assert!(cached_as(&mut datagram.io, name, server));
            }
            let route = datagram.io.sockets[0].ip_to_logical.get(&addr);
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

    /// Waits for `datagram` to look up and send everything.
    async fn send_waiting(datagram: &mut PacketDatagram<DirectUdpIo>) {
        std::future::poll_fn(|cx| {
            datagram.io.poll_waiting(cx);
            if datagram.io.waiting.is_empty() {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        })
        .await
    }

    async fn send_now(
        datagram: &mut PacketDatagram<DirectUdpIo>,
        pkt: UdpPacket,
    ) -> io::Result<()> {
        datagram.send(pkt).await?;
        send_waiting(datagram).await;
        Ok(())
    }

    /// Queue `pkt` as if DNS had just returned `server` and the system had no
    /// route to it. Which real addresses have no route depends on the host.
    fn send_unreachable(io: &mut DirectUdpIo, pkt: UdpPacket, server: SocketAddr) {
        let name = pkt.dst_addr.clone();
        io.cache_server(name.clone(), server);
        let error = io::ErrorKind::NetworkUnreachable.into();
        assert!(io.try_other_family(&name, server, &error));
        let mut waiting = Waiting {
            packets: [pkt].into(),
            ..Default::default()
        };
        io.look_up_other_family(&name, server, &mut waiting, error);
        io.waiting.insert(name, waiting);
    }

    #[tokio::test]
    async fn unreachable_first_server_is_replaced_by_the_other_family()
    -> anyhow::Result<()> {
        for (good, bad) in [("127.0.0.1:0", "2001:db8::1"), ("[::1]:0", "192.0.2.1")]
        {
            let mut resolver = MockClashResolver::new();
            resolver
                .expect_resolve_v4()
                .returning(|_, _| Ok(vec![Ipv4Addr::LOCALHOST]));
            resolver.expect_resolve_v6().returning(|_, _| {
                let mapped = Ipv4Addr::LOCALHOST.to_ipv6_mapped();
                Ok(vec![mapped, Ipv6Addr::LOCALHOST])
            });
            let udp = new_udp_socket(None, None, None, None).await?;
            let mut datagram =
                PacketDatagram::new(DirectUdpIo::new(udp, Arc::new(resolver)));
            let Ok(peer) = UdpSocket::bind(good).await else {
                return Ok(()); // no IPv6
            };
            if !datagram.io.is_ipv6 {
                return Ok(());
            }
            let server = peer.local_addr()?;
            let name = SocksAddr::Domain("a.test".into(), server.port());
            let bad = SocketAddr::new(bad.parse()?, server.port());
            send_unreachable(&mut datagram.io, packet(&name), bad);
            send_waiting(&mut datagram).await;

            let wait = Duration::from_secs(2);
            let mut buf = [0; 16];
            let (n, from) =
                tokio::time::timeout(wait, peer.recv_from(&mut buf)).await??;
            assert_eq!(&buf[..n], b"hello");
            peer.send_to(b"reply", from).await?;
            let pkt = tokio::time::timeout(wait, datagram.next())
                .await?
                .context("datagram stream ended")?;
            assert_eq!(pkt.src_addr, name);
            assert!(cached_as(&mut datagram.io, &name, Some(server)));
        }
        Ok(())
    }

    #[tokio::test]
    async fn name_without_a_usable_server_is_not_looked_up_again()
    -> anyhow::Result<()> {
        for found in [true, false] {
            let mut resolver = MockClashResolver::new();
            resolver
                .expect_resolve_v4()
                .times(1)
                .returning(move |_, _| {
                    if found {
                        Ok(vec![Ipv4Addr::LOCALHOST])
                    } else {
                        Err(crate::app::dns::DnsError::NoNameserver)
                    }
                });
            let udp = UdpSocket::bind("127.0.0.1:0").await?;
            let mut datagram =
                PacketDatagram::new(DirectUdpIo::new(udp, Arc::new(resolver)));
            datagram.io.is_ipv6 = true;
            let name = SocksAddr::Domain("a.test".into(), 443);
            let first: SocketAddr = "[2001:db8::1]:443".parse()?;
            // Too large to send, so the other family fails too.
            let oversized = UdpPacket {
                data: vec![0; 65536],
                ..packet(&name)
            };
            send_unreachable(&mut datagram.io, oversized, first);
            send_waiting(&mut datagram).await;
            // Only a successful lookup of the other family is recorded.
            let stages = datagram.io.diagnostics.snapshot();
            assert_eq!(stages.len(), usize::from(found));
            assert!(stages.iter().all(|stage| stage.error.is_none()));
            assert!(cached_as(&mut datagram.io, &name, Some(first)));
        }
        Ok(())
    }

    #[tokio::test]
    async fn other_failures_do_not_change_the_server() -> anyhow::Result<()> {
        let mut datagram = make_datagram().await;
        let (peer, replied) = bind_peer().await?;
        let name = SocksAddr::Domain("a.test".into(), replied.port());
        send_now(&mut datagram, packet(&name)).await?;
        assert_eq!(reply(&peer, &mut datagram).await?, name);

        datagram.io.is_ipv6 = true;
        let other = SocketAddr::from(([192, 0, 2, 1], 443));
        let unreachable = io::ErrorKind::NetworkUnreachable;
        for (dst_addr, dst, kind) in [
            (name, replied, unreachable),
            (other.into(), other, unreachable),
            (
                SocksAddr::Domain("192.0.2.1".into(), 443),
                other,
                unreachable,
            ),
            (
                SocksAddr::Domain("b.test".into(), 443),
                other,
                io::ErrorKind::PermissionDenied,
            ),
        ] {
            let moves = datagram.io.try_other_family(&dst_addr, dst, &kind.into());
            assert!(!moves, "{dst_addr}");
        }
        Ok(())
    }

    /// Linux reports IPv4 as unreachable on an IPv6-only socket, whatever
    /// routes the host has.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn system_error_moves_the_first_packet() -> anyhow::Result<()> {
        let Ok(peer) = UdpSocket::bind("[::1]:0").await else {
            return Ok(()); // no IPv6
        };
        let socket =
            socket2::Socket::new(socket2::Domain::IPV6, socket2::Type::DGRAM, None)?;
        socket.set_only_v6(true)?;
        socket.set_nonblocking(true)?;
        socket.bind(&SocketAddr::from((Ipv6Addr::LOCALHOST, 0)).into())?;
        let udp = UdpSocket::from_std(socket.into())?;

        let mut resolver = MockClashResolver::new();
        resolver
            .expect_resolve()
            .times(1)
            .returning(|_, _| Ok(Some(Ipv4Addr::LOCALHOST.into())));
        resolver
            .expect_resolve_v6()
            .times(1)
            .returning(|_, _| Ok(vec![Ipv6Addr::LOCALHOST]));
        let mut datagram =
            PacketDatagram::new(DirectUdpIo::new(udp, Arc::new(resolver)));
        let server = peer.local_addr()?;
        let name = SocksAddr::Domain("a.test".into(), server.port());
        for _ in 0..2 {
            send_now(&mut datagram, packet(&name)).await?;
            assert_eq!(reply(&peer, &mut datagram).await?, name);
        }
        assert!(cached_as(&mut datagram.io, &name, Some(server)));
        Ok(())
    }

    #[tokio::test]
    async fn resolved_names_are_bounded() -> anyhow::Result<()> {
        let mut datagram = make_datagram().await;
        let (peer, server) = bind_peer().await?;
        let name = |i| SocksAddr::Domain(format!("{i}.test"), server.port());
        let now = Instant::now();
        // The names share a replying server with an IP destination.
        send_now(&mut datagram, packet(&server.into())).await?;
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
            send_now(&mut datagram, packet(&name(added))).await?;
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
        send_now(&mut datagram, packet(&oldest_name)).await?;
        assert_eq!(reply(&oldest, &mut datagram).await?, oldest_name);

        // The state a send and a reply leave for 255 more servers.
        let now = Instant::now();
        for i in 1..=255u8 {
            let server = SocketAddr::from(([192, 0, 2, i], 443));
            let name = SocksAddr::Domain(format!("{i}.test"), 443);
            let route = (name.clone(), now + UDP_DOMAIN_MAP_TTL + REPLY_GRACE);
            datagram.io.resolved.insert(name, (server, now));
            datagram.io.sockets[0].ip_to_logical.insert(server, route);
        }

        send_now(&mut datagram, packet(&new_name)).await?;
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
        send_now(&mut datagram, packet(&replying)).await?;
        assert_eq!(reply(&peer, &mut datagram).await?, replying);
        // DNS succeeds, but the packet is too large to send.
        let unsent = SocksAddr::Domain("b.test".into(), addr.port() ^ 1);
        let oversized = UdpPacket {
            data: vec![0; 65536],
            ..packet(&unsent)
        };
        send_now(&mut datagram, oversized).await?;
        assert!(datagram.io.resolved.contains_key(&unsent));

        for (_, at) in datagram.io.resolved.values_mut() {
            *at = expired;
        }
        let silent = SocketAddr::from(([192, 0, 2, 1], 443));
        datagram.io.sockets[0]
            .ip_to_logical
            .insert(silent, (silent.into(), expired));
        datagram.io.last_sweep = expired;
        assert!(cached_as(&mut datagram.io, &replying, Some(addr)));
        assert_eq!(datagram.io.resolved.len(), 1);
        assert_eq!(datagram.io.sockets[0].ip_to_logical.len(), 1);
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
        assert!(datagram.send(packet(&bad)).await.is_ok());
        send_waiting(&mut datagram).await;
        // A failed first lookup is a DNS failure.
        let stages = datagram.io.diagnostics.snapshot();
        assert_eq!(stages.len(), 1);
        assert_eq!(stages[0].name, ConnectStageName::DestinationDns);
        assert!(stages[0].error.is_some());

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

    #[tokio::test]
    async fn packets_wait_for_one_lookup_in_order() -> anyhow::Result<()> {
        let (peer, addr) = bind_peer().await?;
        let name = SocksAddr::Domain("a.test".into(), addr.port());
        let mut resolver = MockClashResolver::new();
        let mut lookups = 0;
        // The first lookup fails. Its packets are gone, and the next one is a
        // new start.
        resolver
            .expect_resolve_v4()
            .times(2)
            .returning(move |_, _| {
                lookups += 1;
                if lookups == 1 {
                    Err(crate::app::dns::DnsError::NoNameserver)
                } else {
                    Ok(vec![Ipv4Addr::LOCALHOST])
                }
            });
        let udp = UdpSocket::bind("127.0.0.1:0").await?;
        let mut datagram =
            PacketDatagram::new(DirectUdpIo::new(udp, Arc::new(resolver)));
        for round in 0..2u8 {
            for i in 0..3 {
                let data = vec![round, i];
                datagram
                    .send(UdpPacket {
                        data,
                        ..packet(&name)
                    })
                    .await?;
            }
            send_waiting(&mut datagram).await;
        }
        for i in 0..3 {
            let mut buf = [0; 16];
            let n =
                tokio::time::timeout(Duration::from_secs(2), peer.recv(&mut buf))
                    .await??;
            assert_eq!(buf[..n], [1, i]);
        }
        Ok(())
    }

    #[tokio::test]
    async fn waiting_packets_are_bounded() -> anyhow::Result<()> {
        let mut datagram = make_datagram().await;
        let name = |i| SocksAddr::Domain(format!("{i}.test"), 443);
        // Nothing receives, so the lookups have no effect yet.
        for _ in 0..=MAX_WAITING_PER_NAME {
            datagram.send(packet(&name(0))).await?;
        }
        assert_eq!(
            datagram.io.waiting[&name(0)].packets.len(),
            MAX_WAITING_PER_NAME
        );
        for i in 1..=MAX_WAITING {
            datagram.send(packet(&name(i))).await?;
        }
        let names = MAX_WAITING - MAX_WAITING_PER_NAME + 1;
        assert_eq!(datagram.io.waiting.len(), names);
        assert_eq!(datagram.io.lookups.len(), names);
        Ok(())
    }

    /// Full-cone NAT: anyone may send to the outbound socket.
    /// The src_addr of an unsolicited packet falls back to the raw IP.
    #[tokio::test]
    async fn test_full_cone_unsolicited_inbound_accepted() {
        let echo_port = spawn_echo_server().await;
        let mut datagram = make_datagram().await;

        // Read the outbound port before moving `datagram` into the stream.
        let outbound_port = {
            let addr = datagram.io.sockets[0]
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
        let outbound = datagram.io.sockets[0].socket.local_addr().unwrap();
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer_addr = peer.local_addr().unwrap();
        // `Instant` can't go below boot time on some platforms (Windows).
        let Some(stale) =
            Instant::now().checked_sub(UDP_DOMAIN_MAP_TTL + Duration::from_secs(1))
        else {
            return;
        };
        datagram.io.sockets[0].ip_to_logical.insert(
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
