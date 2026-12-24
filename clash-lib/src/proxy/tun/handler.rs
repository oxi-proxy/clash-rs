use super::{
    bindings::{BindingSnapshot, Bindings},
    datagram::handle_inbound_datagram,
    dns,
    runner::TunRunner,
    stream::handle_inbound_stream,
};
use crate::{
    app::{
        dispatcher::Dispatcher,
        dns::ThreadSafeDNSResolver,
        net::{InterfaceSelection, ReceivingTun, SharedOutboundInterface},
    },
    common::socket_mark::SocketMark,
    config::config::{TunConfig, TunDnsHijack},
    session::Network,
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
        TcpAction::Forward(handle_inbound_stream(
            stream,
            self.state.dispatcher.clone(),
            self.state.binding.interface.clone(),
            self.state.mark,
        ))
    }

    async fn run_udp(self, socket: UdpSocket) {
        handle_inbound_datagram(
            socket,
            self.state.dispatcher.clone(),
            self.state.resolver.clone(),
            self.state.binding.interface.clone(),
            self.state.mark,
            self.state.hijack.clone(),
            || self.binding_changed(),
        )
        .await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{app::net::OutboundInterface, proxy::dns_hijack::MAX_IN_FLIGHT};
    use anyhow::Context;
    use futures::{SinkExt, StreamExt};
    use hickory_proto::{
        op::{Message, Query},
        rr::{Name, RecordType},
    };
    use oxi_tun::{NetStack, Packet};
    use std::time::Duration;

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

    #[tokio::test]
    async fn only_unclaimed_traffic_reaches_dispatcher_with_generation_binding()
    -> anyhow::Result<()> {
        use crate::{
            app::dispatcher::DISPATCHED,
            session::{SocksAddr, Type},
        };
        use std::net::SocketAddr;
        use tokio::sync::mpsc;

        crate::setup_default_crypto_provider();
        let cwd = tempfile::tempdir()?;
        let cfg = crate::Config::Str(
            "rules: ['MATCH,REJECT']\ntun: {so-mark: 0, dns-hijack: ['any:5353']}"
                .into(),
        )
        .try_parse()?;
        let runtime =
            crate::create_components(cwd.path().into(), "cache.db", cfg, None)
                .await?;
        let host = &runtime.tun_runner.host;
        host.bindings.publish_binding(snapshot()).await;
        let generation = host.handler().await;
        // The dispatcher default may belong to a different runtime during
        // reload.
        *host.dispatcher.default_interface().write().await = None;
        let TcpAction::Forward(forward) =
            generation.clone().on_tcp(stream(443).await?)
        else {
            anyhow::bail!("ordinary TCP was not forwarded")
        };

        let (input, incoming) = mpsc::unbounded_channel();
        let limit = u16::try_from(MAX_IN_FLIGHT)?;
        let (out, mut replies) = mpsc::channel(MAX_IN_FLIGHT + 1);
        let udp = UdpSocket::new(incoming, out);
        let mut query = Message::query();
        query.add_query(Query::query(
            Name::from_ascii("local.example.")?,
            RecordType::A,
        ));
        let wire = query.to_vec()?;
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
        for port in 1..=limit + 1 {
            enqueue([192, 0, 2, 53], port, 5353)?;
        }
        enqueue([192, 0, 2, 53], 40000, 1234)?;

        let exercise = DISPATCHED.scope(Default::default(), async {
            forward.await;
            // Admit the burst in one poll before any DNS worker can finish.
            let handler = tokio::task::unconstrained(generation.run_udp(udp));
            tokio::pin!(handler);
            assert!(futures::poll!(&mut handler).is_pending());
            let mut ports = Vec::new();
            while ports.len() < MAX_IN_FLIGHT {
                let packet = tokio::select! {
                    biased;
                    () = &mut handler => anyhow::bail!("UDP handler exited"),
                    reply = replies.recv() => reply.context("UDP replies closed")?,
                };
                let Some(etherparse::TransportSlice::Udp(reply)) =
                    etherparse::SlicedPacket::from_ip(packet.data())?.transport
                else {
                    anyhow::bail!("expected UDP reply")
                };
                ports.push(reply.destination_port());
            }
            ports.sort_unstable();
            assert_eq!(ports, (1..=limit).collect::<Vec<_>>());
            drop(input);
            handler.await;
            assert!(replies.recv().await.is_none());
            anyhow::Ok(DISPATCHED.with(std::cell::RefCell::take))
        });
        let sessions =
            tokio::time::timeout(Duration::from_secs(3), exercise).await??;
        assert_eq!(sessions.len(), 2);
        for (sess, (network, port)) in sessions
            .iter()
            .zip([(Network::Tcp, 443), (Network::Udp, 1234)])
        {
            assert_eq!(sess.typ, Type::Tun);
            assert_eq!(sess.network, network);
            assert_eq!(sess.source, SocketAddr::from(([192, 0, 2, 1], 40000)));
            assert_eq!(
                sess.destination,
                SocksAddr::Ip(([192, 0, 2, 53], port).into())
            );
            assert!(
                matches!(&sess.iface, Some(OutboundInterface::Explicit(i)) if i.index == 42)
            );
            assert_eq!(sess.so_mark, Some(0.into()));
        }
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
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        let (out, mut sent) = tokio::sync::mpsc::channel(1);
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
        let ip = crate::app::dns::EnhancedResolver::ip_list_of_message(&answer)
            .into_iter()
            .next()
            .context("missing fake IP")?;
        assert!(resolver.is_fake_ip_range(ip).await);
        assert_eq!(
            runtime.dns_resolver.reverse_lookup(ip).await.as_deref(),
            Some("local.example")
        );
        assert_eq!(
            resolver.reverse_lookup(ip).await.as_deref(),
            Some("local.example")
        );
        Ok(())
    }
}
