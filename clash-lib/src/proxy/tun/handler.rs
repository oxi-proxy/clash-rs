use super::{
    bindings::{BindingSnapshot, Bindings},
    datagram::inbound_datagram,
    dns,
    runner::TunRunner,
};
use crate::{
    app::{
        dispatcher::Dispatcher,
        dns::ThreadSafeDNSResolver,
        net::{InterfaceSelection, ReceivingTun, SharedOutboundInterface},
    },
    common::socket_mark::SocketMark,
    config::config::{TunConfig, TunDnsHijack},
    proxy::datagram::ChannelDatagram,
    session::{Network, Session, Type},
};
use oxi_tun::{
    HandlerFactory, TcpAction, TcpStream, TunHandler, TunHost, UdpSocket,
};
use std::sync::Arc;
use tokio::sync::Semaphore;
use tracing::debug;

#[derive(Clone)]
pub(crate) struct ClashHost {
    bindings: Bindings,
    dispatcher: Arc<Dispatcher>,
    hijack: TunDnsHijack,
    mark: Option<SocketMark>,
}

impl TunRunner {
    pub(crate) fn new(
        cfg: TunConfig,
        interface: SharedOutboundInterface,
        selection: InterfaceSelection,
        dispatcher: Arc<Dispatcher>,
        resolver: ThreadSafeDNSResolver,
        dispatch_active: bool,
    ) -> Self {
        let host = ClashHost {
            bindings: Bindings::new(
                interface,
                dispatcher.default_interface().clone(),
                selection,
                resolver,
                dispatch_active,
            ),
            dispatcher,
            hijack: cfg.dns_interception.clone(),
            mark: cfg.so_mark,
        };
        Self::with_host(cfg.into(), host)
    }
}

impl ClashHost {
    pub(super) async fn activate_bindings(&self) {
        self.bindings.activate_dispatch().await;
    }
}

impl TunHost for ClashHost {
    type Network = Bindings;
    type Registration = ReceivingTun;

    fn register(&self, index: u32) -> ReceivingTun {
        ReceivingTun::register(index)
    }

    fn network_changes(&self) -> Self::Network {
        self.bindings.clone()
    }
}

impl HandlerFactory for ClashHost {
    type Handler = Generation;

    async fn handler(&self) -> Generation {
        Generation {
            state: Arc::new(GenerationState {
                dispatcher: self.dispatcher.clone(),
                binding: self.bindings.snapshot().await,
                resolver: self.bindings.resolver.clone(),
                mark: self.mark,
                hijack: self.hijack.clone(),
                tcp_dns: Arc::new(Semaphore::new(dns::MAX_TCP_SESSIONS)),
            }),
        }
    }
}

#[derive(Clone)]
pub(crate) struct Generation {
    state: Arc<GenerationState>,
}

struct GenerationState {
    dispatcher: Arc<Dispatcher>,
    binding: BindingSnapshot,
    resolver: ThreadSafeDNSResolver,
    mark: Option<SocketMark>,
    hijack: TunDnsHijack,
    tcp_dns: Arc<Semaphore>,
}

impl Generation {
    fn session(&self, network: Network) -> Session {
        Session {
            network,
            typ: Type::Tun,
            iface: self.state.binding.interface.clone().inspect(|iface| {
                debug!(
                    "selecting outbound interface: {iface:?} for tun {network} \
                     traffic"
                );
            }),
            so_mark: self.state.mark,
            ..Default::default()
        }
    }

    fn tcp_session(&self, stream: &TcpStream) -> Session {
        Session {
            source: stream.local_addr(),
            destination: stream.remote_addr().into(),
            ..self.session(Network::Tcp)
        }
    }

    fn udp_session(
        &self,
        socket: UdpSocket,
    ) -> (Session, ChannelDatagram, impl Future<Output = ()>) {
        let (packets, pump) = inbound_datagram(
            socket,
            self.state.resolver.clone(),
            self.state.hijack.clone(),
            || self.binding_changed(),
        );
        (self.session(Network::Udp), packets, pump)
    }
}

impl TunHandler for Generation {
    fn binding_changed(&self) -> bool {
        self.state.binding.changed()
    }

    fn on_tcp(
        self,
        stream: TcpStream,
    ) -> TcpAction<
        impl Future<Output = ()> + Send + 'static,
        impl Future<Output = ()> + Send + 'static,
    > {
        if self
            .state
            .hijack
            .matches(stream.remote_addr(), Network::Tcp)
        {
            let Ok(permit) = self.state.tcp_dns.clone().try_acquire_owned() else {
                return TcpAction::Drop;
            };
            return TcpAction::Local(async move {
                let _permit = permit;
                if let Err(e) = dns::serve_tcp(stream, &self.state.resolver).await {
                    debug!("TUN TCP DNS session ended: {e}");
                }
            });
        }
        TcpAction::Forward(async move {
            let sess = self.tcp_session(&stream);
            debug!("new tun TCP session assigned: {}", sess);
            let dispatcher = self.state.dispatcher.clone();
            drop(self);
            dispatcher.dispatch_stream(sess, Box::new(stream)).await;
        })
    }

    async fn run_udp(self, socket: UdpSocket) {
        let (sess, packets, pump) = self.udp_session(socket);
        let session =
            self.state
                .dispatcher
                .datagram_session(sess, Box::new(packets), None);
        tokio::select! {
            () = session => {}
            () = pump => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        app::{
            dns::{Client, DnsError, EnhancedResolver},
            net::OutboundInterface,
        },
        proxy::{datagram::UdpPacket, dns_hijack::MAX_IN_FLIGHT},
        session::SocksAddr,
    };
    use anyhow::Context;
    use futures::{SinkExt, StreamExt};
    use hickory_proto::{
        op::{Message, Query},
        rr::{Name, RecordType},
    };
    use oxi_tun::{NetStack, Packet};
    use std::{net::SocketAddr, time::Duration};
    use tokio::sync::mpsc;
    use tokio_util::sync::CancellationToken;

    async fn components(hijack: &str) -> anyhow::Result<crate::RuntimeComponents> {
        crate::setup_default_crypto_provider();
        let cwd = tempfile::tempdir()?;
        let cfg = crate::Config::Str(format!(
            "dns: {{enable: true, enhanced-mode: fake-ip, nameserver: \
             [192.0.2.53]}}\ntun: {{dns-hijack: {hijack}}}"
        ))
        .try_parse()?;
        Ok(
            crate::create_components(cwd.path().into(), "cache.db", cfg, None)
                .await?,
        )
    }

    fn syn(port: u16) -> anyhow::Result<Packet> {
        let mut wire = Vec::new();
        etherparse::PacketBuilder::ipv4([192, 0, 2, 1], [192, 0, 2, 53], 64)
            .tcp(40000, port, 1, 1024)
            .syn()
            .write(&mut wire, &[])?;
        Ok(Packet::new(wire))
    }

    async fn stream(port: u16) -> anyhow::Result<TcpStream> {
        let (stack, mut listener, _udp) = NetStack::new();
        let (mut input, _output) = stack.split();
        input.send(syn(port)?).await?;
        tokio::time::timeout(Duration::from_secs(3), listener.next())
            .await?
            .context("no TCP stream")
    }

    #[tokio::test]
    async fn system_resolver_and_binding_snapshot_follow_component_assembly()
    -> anyhow::Result<()> {
        crate::setup_default_crypto_provider();
        let cwd = tempfile::tempdir()?;
        let cfg = crate::Config::Str("{}".into()).try_parse()?;
        let runtime =
            crate::create_components(cwd.path().into(), "cache.db", cfg, None)
                .await?;
        let host = &runtime.tun_runner.host;
        let old = host.handler().await;
        assert!(matches!(
            old.state.resolver.kind(),
            crate::app::dns::ResolverKind::System
        ));
        assert!(Arc::ptr_eq(&old.state.resolver, &runtime.dns_resolver));
        assert!(old.state.binding.interface.is_none());
        host.bindings.publish_binding(snapshot()).await;
        assert!(old.binding_changed());
        let next = host.handler().await;
        assert!(!next.binding_changed());
        assert!(
            matches!(&next.state.binding.interface, Some(OutboundInterface::Explicit(i)) if i.index == 42)
        );
        assert!(old.state.binding.interface.is_none());
        Ok(())
    }

    fn snapshot() -> OutboundInterface {
        OutboundInterface::Explicit(crate::app::net::InterfaceInfo {
            name: "snapshot".into(),
            index: 42,
            addr_v4: None,
            addr_v6: None,
            netmask_v4: None,
            netmask_v6: None,
            broadcast_v4: None,
            broadcast_v6: None,
            mac_addr: None,
        })
    }

    #[derive(Debug)]
    struct PausedDns {
        started: Semaphore,
        release: CancellationToken,
    }

    #[async_trait::async_trait]
    impl Client for PausedDns {
        fn id(&self) -> String {
            "paused".into()
        }

        async fn exchange(&self, query: &Message) -> Result<Message, DnsError> {
            self.started.add_permits(1);
            self.release.cancelled().await;
            let mut reply =
                Message::response(query.metadata.id, query.metadata.op_code);
            reply.add_queries(query.queries.iter().cloned());
            Ok(reply)
        }
    }

    fn assert_binding(sess: &Session, network: Network) {
        assert_eq!(sess.typ, Type::Tun);
        assert_eq!(sess.network, network);
        assert!(
            matches!(&sess.iface, Some(OutboundInterface::Explicit(i)) if i.index == 42)
        );
        assert_eq!(sess.so_mark, Some(0.into()));
    }

    async fn dns_reply_ports(
        replies: &mut mpsc::Receiver<Packet>,
    ) -> anyhow::Result<Vec<u16>> {
        let mut ports = Vec::new();
        while ports.len() < MAX_IN_FLIGHT {
            let packet = replies.recv().await.context("UDP replies closed")?;
            let Some(etherparse::TransportSlice::Udp(reply)) =
                etherparse::SlicedPacket::from_ip(packet.data())?.transport
            else {
                anyhow::bail!("expected UDP reply")
            };
            ports.push(reply.destination_port());
        }
        ports.sort_unstable();
        Ok(ports)
    }

    async fn check_dispatch(
        generation: Generation,
        observed: &mut mpsc::UnboundedReceiver<(Session, Option<UdpPacket>)>,
        payload: &[u8],
    ) -> anyhow::Result<()> {
        let src = SocketAddr::from(([192, 0, 2, 1], 40000));
        let (udp, packet) = observed.recv().await.context("dispatcher closed")?;
        assert_binding(&udp, Network::Udp);
        let packet = packet.context("missing ordinary UDP")?;
        assert_eq!(packet.src_addr, SocksAddr::Ip(src));
        assert_eq!(
            packet.dst_addr,
            SocksAddr::Ip(([192, 0, 2, 53], 1234).into())
        );
        assert_eq!(packet.data, payload);

        let dispatcher = generation.state.dispatcher.clone();
        let TcpAction::Forward(forward) = generation.on_tcp(stream(443).await?)
        else {
            anyhow::bail!("ordinary TCP was not forwarded")
        };
        forward.await;
        let (tcp, packet) = observed.try_recv()?;
        assert!(packet.is_none(), "unexpected extra UDP dispatch");
        assert_binding(&tcp, Network::Tcp);
        assert_eq!(tcp.source, src);
        assert_eq!(
            tcp.destination,
            SocksAddr::Ip(([192, 0, 2, 53], 443).into())
        );

        // UDP connects in a separate task. Both sessions must reach REJECT
        // before the DNS upstream is released.
        let mut failures = dispatcher.dial_failures();
        while failures.len() < 2 {
            tokio::task::yield_now().await;
            failures = dispatcher.dial_failures();
        }
        failures.sort_by_key(|f| f.port);
        assert_eq!(failures.len(), 2);
        for (failure, (network, port)) in
            failures.iter().zip([("TCP", 443), ("UDP", 1234)])
        {
            assert_eq!(failure.network, network);
            assert_eq!(failure.port, port);
            assert_eq!(failure.outbound, "REJECT");
        }
        Ok(())
    }

    async fn dispatch_generation(
        upstream: Arc<PausedDns>,
    ) -> anyhow::Result<Generation> {
        crate::setup_default_crypto_provider();
        let cwd = tempfile::tempdir()?;
        let cfg = crate::Config::Str(
            "rules: ['MATCH,REJECT']\ntun: {so-mark: 0, dns-hijack: ['any:5353']}"
                .into(),
        )
        .try_parse()?;
        let mut runtime =
            crate::create_components(cwd.path().into(), "cache.db", cfg, None)
                .await?;
        let host = &mut runtime.tun_runner.host;
        host.bindings.resolver =
            Arc::new(EnhancedResolver::with_main(vec![upstream]));
        host.bindings.publish_binding(snapshot()).await;
        let generation = host.handler().await;
        *host.dispatcher.default_interface().write().await = None;
        Ok(generation)
    }

    #[tokio::test]
    async fn ordinary_traffic_progresses_while_udp_dns_is_saturated()
    -> anyhow::Result<()> {
        let upstream = Arc::new(PausedDns {
            started: Semaphore::new(0),
            release: CancellationToken::new(),
        });
        let generation = dispatch_generation(upstream.clone()).await?;
        let (input, incoming) = mpsc::unbounded_channel();
        let (out, mut replies) = mpsc::channel(MAX_IN_FLIGHT + 1);
        let mut observed = generation.state.dispatcher.observe_inbound();
        let udp = generation.clone().run_udp(UdpSocket::new(incoming, out));

        let mut query = Message::query();
        query.add_query(Query::query(
            Name::from_ascii("local.example.")?,
            RecordType::A,
        ));
        let wire = query.to_vec()?;
        let limit = u16::try_from(MAX_IN_FLIGHT)?;
        let exercise = async {
            let enqueue = |dst, src_port, port| -> anyhow::Result<()> {
                let mut packet = Vec::new();
                etherparse::PacketBuilder::ipv4([192, 0, 2, 1], dst, 64)
                    .udp(src_port, port)
                    .write(&mut packet, &wire)?;
                input
                    .send(Packet::new(packet))
                    .map_err(|_| anyhow::anyhow!("UDP closed"))?;
                Ok(())
            };
            enqueue([224, 0, 0, 251], 40000, 5353)?;
            enqueue([239, 1, 2, 3], 40000, 1234)?;
            for port in 1..=limit {
                enqueue([192, 0, 2, 53], port, 5353)?;
            }
            upstream.started.acquire_many(limit.into()).await?.forget();
            enqueue([192, 0, 2, 53], limit + 1, 5353)?;
            enqueue([192, 0, 2, 53], 40000, 1234)?;

            check_dispatch(generation, &mut observed, &wire).await?;
            assert!(replies.is_empty());

            upstream.release.cancel();
            assert_eq!(
                dns_reply_ports(&mut replies).await?,
                (1..=limit).collect::<Vec<_>>()
            );
            drop(input);
            assert!(replies.recv().await.is_none());
            assert_eq!(upstream.started.available_permits(), 0, "extra DNS lookup");
            anyhow::Ok(())
        };
        tokio::time::timeout(Duration::from_secs(3), async {
            let ((), result) = tokio::join!(udp, exercise);
            result
        })
        .await
        .context("TUN dispatch stalled during the DNS saturation test")??;
        assert!(observed.try_recv().is_err(), "unexpected extra dispatch");
        Ok(())
    }

    #[tokio::test]
    async fn tcp_dns_claims_capacity_before_scheduling_and_releases_on_cancel()
    -> anyhow::Result<()> {
        let runtime = components("['192.0.2.53:5353']").await?;
        let generation: Generation = runtime.tun_runner.host.handler().await;
        assert!(matches!(
            generation.clone().on_tcp(stream(53).await?),
            TcpAction::Forward(_)
        ));
        let _busy = generation
            .state
            .tcp_dns
            .try_acquire_many((dns::MAX_TCP_SESSIONS - 1).try_into()?)?;
        let (stack, mut listener, _udp) = NetStack::new();
        let (mut input, _output) = stack.split();
        input.send(syn(5353)?).await?;
        let dns_stream =
            tokio::time::timeout(Duration::from_secs(3), listener.next())
                .await?
                .context("no TCP DNS stream")?;
        let TcpAction::Local(local) = generation.clone().on_tcp(dns_stream) else {
            anyhow::bail!("expected a local DNS session")
        };
        assert_eq!(generation.state.tcp_dns.available_permits(), 0);
        assert!(matches!(
            generation.clone().on_tcp(stream(5353).await?),
            TcpAction::Drop
        ));
        let mut sessions = futures::stream::FuturesUnordered::new();
        sessions.push(local);
        assert!(futures::poll!(sessions.next()).is_pending());
        assert_eq!(generation.state.tcp_dns.available_permits(), 0);
        drop(sessions);
        assert_eq!(generation.state.tcp_dns.available_permits(), 1);
        let legacy = components("true").await?;
        let generation = legacy.tun_runner.host.handler().await;
        assert!(matches!(
            generation.on_tcp(stream(53).await?),
            TcpAction::Forward(_)
        ));
        Ok(())
    }

    #[tokio::test]
    async fn udp_dns_uses_the_runtime_fake_ip_pool_and_preserves_addresses()
    -> anyhow::Result<()> {
        let runtime = components("['192.0.2.53:5353']").await?;
        let generation = runtime.tun_runner.host.handler().await;
        let resolver = &generation.state.resolver;
        assert!(matches!(
            resolver.kind(),
            crate::app::dns::ResolverKind::Clash
        ));
        assert!(Arc::ptr_eq(resolver, &runtime.dns_resolver));
        let (stack, _tcp, udp) = NetStack::new();
        let (mut input, mut output) = stack.split();
        let (tx, rx) = mpsc::unbounded_channel();
        let (out, mut sent) = mpsc::channel(1);
        let (mut read, mut write) = UdpSocket::new(rx, out).split();
        let mut query = Message::query();
        query.metadata.id = 714;
        query.add_query(Query::query(
            Name::from_ascii("local.example.")?,
            RecordType::A,
        ));
        let src: std::net::SocketAddr = "192.0.2.1:1234".parse()?;
        let dst: std::net::SocketAddr = "192.0.2.53:5353".parse()?;
        write.send((query.to_vec()?, src, dst).into()).await?;
        input
            .send(sent.recv().await.context("missing query")?)
            .await?;
        let reply = tokio::time::timeout(Duration::from_secs(3), async {
            tokio::select! {
                () = generation.clone().run_udp(udp) => anyhow::bail!("UDP handler exited"),
                reply = output.next() => Ok::<_, anyhow::Error>(reply.context("stack closed")??),
            }
        }).await??;
        tx.send(reply)
            .map_err(|_| anyhow::anyhow!("client closed"))?;
        let reply = read.recv().await.context("missing reply")?;
        assert_eq!((reply.local_addr, reply.remote_addr), (dst, src));
        let answer = Message::from_vec(reply.data())?;
        assert_eq!(answer.metadata.id, 714);
        let ip = EnhancedResolver::ip_list_of_message(&answer)
            .into_iter()
            .next()
            .context("missing fake IP")?;
        assert!(resolver.is_fake_ip_range(ip).await);
        assert_eq!(
            runtime.dns_resolver.reverse_lookup(ip).await.as_deref(),
            Some("local.example")
        );
        Ok(())
    }
}
