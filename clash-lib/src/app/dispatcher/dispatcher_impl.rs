use super::Tracker;
use crate::{
    app::{
        dispatcher::relay::copy_bidirectional,
        dns::ClashResolver,
        net::{SharedOutboundInterface, get_interface_by_name},
        outbound::manager::ThreadSafeOutboundManager,
        router::{ArcRouter, RuleEntry},
    },
    config::{
        def::RunMode,
        internal::proxy::{PROXY_DIRECT, PROXY_GLOBAL},
    },
    proxy::{
        AnyDatagram, AnyOutboundHandler, AnyStream, OutboundHandler, OutboundType,
        ProxyError, UdpSharing,
        datagram::{UdpPacket, is_sink_closed},
        utils::ToCanonical,
    },
    session::{
        ConnectDiagnostics, ConnectStageName, ConnectStageOutcome, Network, Session,
        SocksAddr,
    },
};
use futures::{FutureExt, SinkExt, StreamExt, stream::FuturesUnordered};
// 32-bit MIPS has no native 64-bit atomics; use portable_atomic like the rest
// of the crate.
use portable_atomic::AtomicU64;
use std::{
    collections::{HashMap, HashSet},
    fmt::{Debug, Formatter},
    future::poll_fn,
    net::SocketAddr,
    sync::{
        Arc, Mutex, Weak,
        atomic::{AtomicBool, AtomicU8, Ordering},
    },
    time::Duration,
};
use tokio::{io::AsyncWriteExt, sync::RwLock, task::JoinHandle, time::Instant};
use tracing::{Instrument, debug, error, info, info_span, instrument, trace, warn};

use crate::{
    app::dns::ThreadSafeDNSResolver,
    common::{domain_name::normalize_domain, utils::LockResultExt},
};

use super::{
    dial_failures::{DialFailure, DialFailures},
    statistics_manager::Manager,
};

/// An explicit size wins; iOS defaults small to fit the Network Extension
/// memory limit.
fn relay_buffer_size(explicit: Option<usize>, ios: bool) -> usize {
    explicit.unwrap_or(if ios {
        super::relay::SMALL_BUFFER_SIZE
    } else {
        super::relay::DEFAULT_BUFFER_SIZE
    })
}

pub struct Dispatcher {
    outbound_manager: ThreadSafeOutboundManager,
    router: ArcRouter,
    resolver: ThreadSafeDNSResolver,
    /// Holds a [`RunMode`].
    mode: Arc<AtomicU8>,
    manager: Arc<Manager>,
    dial_failures: DialFailures,
    tcp_buffer_size: usize,
    /// For sessions that no rule binds to another interface. The dispatcher
    /// after a reload shares it.
    default_interface: SharedOutboundInterface,
    #[cfg(all(test, feature = "tun"))]
    inbound_observer: std::sync::OnceLock<
        tokio::sync::mpsc::UnboundedSender<(Session, Option<UdpPacket>)>,
    >,
}

pub(crate) struct DispatcherOptions {
    pub outbound_manager: ThreadSafeOutboundManager,
    pub router: ArcRouter,
    pub resolver: ThreadSafeDNSResolver,
    pub mode: RunMode,
    pub statistics_manager: Arc<Manager>,
    pub tcp_buffer_size: Option<usize>,
    pub default_interface: SharedOutboundInterface,
}

impl Debug for Dispatcher {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Dispatcher").finish()
    }
}

impl Dispatcher {
    pub(crate) fn statistics_manager(&self) -> Arc<Manager> {
        self.manager.clone()
    }

    pub(crate) fn new(options: DispatcherOptions) -> Self {
        Self {
            #[cfg(all(test, feature = "tun"))]
            inbound_observer: Default::default(),
            default_interface: options.default_interface,
            outbound_manager: options.outbound_manager,
            router: options.router,
            resolver: options.resolver,
            mode: Arc::new(AtomicU8::new(options.mode as u8)),
            manager: options.statistics_manager,
            dial_failures: DialFailures::default(),
            tcp_buffer_size: relay_buffer_size(
                options.tcp_buffer_size,
                cfg!(target_os = "ios"),
            ),
        }
    }

    /// Recent failed outbound connects, oldest first.
    pub fn dial_failures(&self) -> Vec<DialFailure> {
        self.dial_failures.list()
    }

    pub fn set_mode(&self, mode: RunMode) {
        info!("run mode switched to {}", mode);

        mode.store(&self.mode);
    }

    pub fn get_mode(&self) -> RunMode {
        RunMode::load(&self.mode)
    }

    pub(crate) fn default_interface(&self) -> &SharedOutboundInterface {
        &self.default_interface
    }

    /// A session to dial `destination` through a chosen outbound.
    #[cfg(feature = "mcp")]
    pub(crate) async fn internal_session(&self, destination: SocksAddr) -> Session {
        Session {
            typ: crate::session::Type::Http,
            destination,
            iface: self.default_interface.read().await.clone(),
            ..Default::default()
        }
    }

    /// Dial a connection originating in the core using the active routing
    /// policy.
    pub(crate) async fn connect_internal(
        &self,
        mut sess: Session,
    ) -> std::io::Result<crate::proxy::ConnectedStream> {
        let (_, handler, _) = select_outbound(
            &mut sess,
            self.get_mode(),
            &self.router,
            &self.outbound_manager,
            &self.default_interface,
            None,
        )
        .await
        .ok_or(crate::common::errors::ProxyError::NoOutbound)?;
        handler.connect_stream(&sess, self.resolver.clone()).await
    }

    #[cfg(all(test, feature = "tun"))]
    pub(crate) fn observe_inbound(
        &self,
    ) -> tokio::sync::mpsc::UnboundedReceiver<(Session, Option<UdpPacket>)> {
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        assert!(
            self.inbound_observer.set(tx).is_ok(),
            "observer already installed"
        );
        rx
    }

    #[instrument(skip(self, sess, lhs))]
    pub async fn dispatch_stream(self: Arc<Self>, sess: Session, lhs: AnyStream) {
        #[cfg(all(test, feature = "tun"))]
        if let Some(observer) = self.inbound_observer.get() {
            let _ = observer.send((sess.clone(), None));
        }
        self.dispatch_stream_to(sess, lhs, None).await;
    }

    pub(crate) async fn dispatch_stream_to(
        self: Arc<Self>,
        mut sess: Session,
        mut lhs: AnyStream,
        proxy: Option<&str>,
    ) {
        sess.connect_diagnostics.record_event_once(
            ConnectStageName::InboundReceived,
            crate::session::ConnectStageOutcome::Success,
            None,
        );
        let diagnostic_started = std::time::Instant::now();
        let dest: SocksAddr =
            match reverse_lookup(&self.resolver, &sess.destination).await {
                Some(dest) => dest,
                None => {
                    let err = ProxyError::TargetResolution;
                    sess.connect_diagnostics.record_failure(
                        ConnectStageName::TargetResolution,
                        diagnostic_started,
                        &err,
                    );
                    self.manager.record_failed_connection(&sess, &err);
                    debug!("failed to resolve destination {}", sess);
                    return;
                }
            };
        sess.connect_diagnostics
            .record_success(ConnectStageName::TargetResolution, diagnostic_started);

        sess.destination = dest.clone();

        let mode = self.get_mode();
        let routing_started = std::time::Instant::now();
        let Some((outbound_name, handler, rule)) = select_outbound(
            &mut sess,
            mode,
            &self.router,
            &self.outbound_manager,
            &self.default_interface,
            proxy,
        )
        .await
        else {
            let err = ProxyError::NoOutbound;
            sess.connect_diagnostics.record_failure(
                ConnectStageName::RouteSelection,
                routing_started,
                &err,
            );
            self.manager.record_failed_connection(&sess, &err);
            return;
        };
        sess.connect_diagnostics
            .record_success(ConnectStageName::RouteSelection, routing_started);

        sess.quality_run = self.manager.proxy_quality().run();
        sess.record_proxy_attempt(handler.as_ref());
        let connect = handler
            .connect_stream(&sess, self.resolver.clone())
            .instrument(
                info_span!("connect_stream", outbound_name = outbound_name,),
            );
        let connect_result = sess
            .connect_diagnostics
            .timed(ConnectStageName::OutboundConnect, connect)
            .await;
        match connect_result {
            Ok(rhs) => {
                debug!("remote connection established {}", sess);
                let (tracker, closed) = Tracker::new(
                    rhs.chain,
                    self.manager.clone(),
                    sess.clone(),
                    rule.map(|r| r.matcher()),
                );
                let tcp_buffer_size = self.tcp_buffer_size;
                // A relay can outlive a reload; do not keep the old config.
                drop(handler);
                drop(self);
                match copy_bidirectional(
                    lhs,
                    rhs.io,
                    tracker,
                    closed,
                    tcp_buffer_size,
                    Duration::from_secs(10),
                    Duration::from_secs(10),
                )
                .instrument(info_span!(
                    "copy_bidirectional",
                    outbound_name = outbound_name,
                ))
                .await
                {
                    Ok((up, down)) => {
                        debug!(
                            "connection {} closed with {} bytes up, {} bytes down",
                            sess, up, down
                        );
                    }
                    Err(err) => match err {
                        crate::app::dispatcher::relay::CopyBidirectionalError::LeftClosed(
                            err,
                        ) => match err.kind() {
                            std::io::ErrorKind::UnexpectedEof
                            | std::io::ErrorKind::ConnectionReset
                            | std::io::ErrorKind::BrokenPipe => {
                                debug!(
                                    "connection {} closed with error {} by local",
                                    sess, err
                                );
                            }
                            _ => {
                                warn!(
                                    "connection {} closed with error {} by local",
                                    sess, err
                                );
                            }
                        },
                        crate::app::dispatcher::relay::CopyBidirectionalError::RightClosed(
                            err,
                        ) => match err.kind() {
                            std::io::ErrorKind::UnexpectedEof
                            | std::io::ErrorKind::ConnectionReset
                            | std::io::ErrorKind::BrokenPipe => {
                                debug!(
                                    "connection {} closed with error {} by remote",
                                    sess, err
                                );
                            }
                            _ => {
                                warn!(
                                    "connection {} closed with error {} by remote",
                                    sess, err
                                );
                            }
                        },
                        crate::app::dispatcher::relay::CopyBidirectionalError::Other(err) => {
                            match err.kind() {
                                std::io::ErrorKind::UnexpectedEof
                                | std::io::ErrorKind::ConnectionReset
                                | std::io::ErrorKind::BrokenPipe => {
                                    debug!(
                                        "connection {} closed with error {}",
                                        sess, err
                                    );
                                }
                                _ => {
                                    warn!(
                                        "connection {} closed with error {}",
                                        sess, err
                                    );
                                }
                            }
                        }
                    },
                }
            }
            Err(err) => {
                warn!(
                    "failed to establish remote connection {}, error: {}",
                    sess, err
                );
                let failure = self.manager.record_failed_connection(&sess, &err);
                self.dial_failures.record(
                    &sess,
                    &outbound_name,
                    rule.map(|r| r.matcher()),
                    &err,
                    failure,
                );
                if let Err(e) = lhs.shutdown().await {
                    warn!("error closing local connection {}: {}", sess, e)
                }
            }
        }
    }

    /// Dispatch a UDP packet to outbound handler
    /// returns the close sender
    #[instrument(skip(udp_inbound))]
    #[must_use]
    pub async fn dispatch_datagram(
        &self,
        sess: Session,
        udp_inbound: AnyDatagram,
    ) -> tokio::sync::oneshot::Sender<u8> {
        let forwarding = self.datagram_session(sess, udp_inbound, None);
        let (close_sender, close_receiver) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            tokio::pin!(forwarding);
            tokio::select! {
                () = &mut forwarding => {},
                signal = close_receiver => {
                    if signal.is_err() { forwarding.await; }
                }
            }
        });
        close_sender
    }

    pub(crate) fn datagram_session(
        &self,
        sess: Session,
        udp_inbound: AnyDatagram,
        proxy: Option<String>,
    ) -> impl Future<Output = ()> + Send + use<> {
        let outbound_handle_guard = TimeoutUdpSessionManager::new();

        let router = self.router.clone();
        let outbound_manager = self.outbound_manager.clone();
        let resolver = self.resolver.clone();
        let mode = self.mode.clone();
        let manager = self.manager.clone();
        let dial_failures = self.dial_failures.clone();
        let default_interface = self.default_interface.clone();
        #[cfg(all(test, feature = "tun"))]
        let observer = self.inbound_observer.get().cloned();

        #[rustfmt::skip]
        /*
         *  implement details
         *
         *  data structure:
         *    local_r, local_w: stream/sink pair
         *    remote_r, remote_w: stream/sink pair
         *    remote_receiver_r, remote_receiver_w: channel pair
         *    remote_sender, remote_forwarder: channel pair
         *
         *  data flow:
         *    => local_r => init packet => connect_datagram => remote_sender     => remote_forwarder         => remote_w
         *    => local_w                                    <= remote_receiver_r <= NAT + remote_receiver_w  <= remote_r
         *
         *  notice:
         *    the NAT is binded to the session in the dispatch_datagram function arg and the closure
         *    so we need not to add a global NAT table and do the translation
         */
        let (mut local_w, mut local_r) = udp_inbound.split();
        let (remote_receiver_w, mut remote_receiver_r) =
            tokio::sync::mpsc::channel(256);

        let reply_session = sess.clone();
        let forward = async move {
            // Never waits on the outbound: a slow connect or a congested
            // association must not hold up other flows of this session.
            let send = async |route: &CachedRoute, packet: UdpPacket| {
                let Some(handler) = outbound_handler(
                    &outbound_manager,
                    &route.outbound_name,
                    proxy.is_some(),
                )
                .await
                else {
                    return;
                };
                let key = OutboundHandleKey {
                    outbound_name: route.outbound_name.clone(),
                    src_addr: packet.src_addr.clone().must_into_socket_addr(),
                    destination: None,
                    iface: route.sess.iface.as_ref().map(|iface| iface.index),
                };
                let handlers =
                    UdpSessionHandlers::new(&handlers_in_use(&handler).await);
                outbound_handle_guard
                    .dispatch(
                        key,
                        handlers,
                        (packet, route.dest.clone()),
                        udp_sharing(&handler),
                        |forwarder, activity| {
                            let mut attempt_session = route.sess.clone();
                            attempt_session.connect_diagnostics =
                                route.sess.connect_diagnostics.fork();
                            attempt_session.attempted_proxies = Default::default();
                            tokio::spawn(connect_udp_association(
                                handler.clone(),
                                attempt_session,
                                resolver.clone(),
                                manager.clone(),
                                dial_failures.clone(),
                                route.rule.map(|index| (router.clone(), index)),
                                forwarder,
                                remote_receiver_w.clone(),
                                activity,
                            ))
                        },
                    )
                    .await;
            };

            // Routing runs once per flow; later packets reuse the decision.
            let mut routes = RouteCache::default();
            // Flows whose rules wait for DNS are routed side by side, while
            // their packets wait here. A new mode or destination (a reassigned
            // fake IP) is routed anew.
            let mut routing = FuturesUnordered::new();
            let mut waiting: HashMap<(RouteKey, SocksAddr, RunMode), Vec<_>> =
                HashMap::new();
            let mut failed_destinations = HashSet::new();
            loop {
                let packet = tokio::select! {
                    Some(routed) = routing.next() => {
                        let (key, route): (RouteKey, CachedRoute) = routed;
                        let flow = (key, route.dest.clone(), route.mode);
                        for packet in waiting.remove(&flow).unwrap_or_default() {
                            send(&route, packet).await;
                        }
                        routes.insert(flow.0, route);
                        continue;
                    }
                    packet = local_r.next() => packet,
                };
                let Some(mut packet) = packet else { break };
                // Observe each datagram before address rewriting and route
                // caching.
                #[cfg(all(test, feature = "tun"))]
                if let Some(observer) = &observer {
                    let _ = observer.send((sess.clone(), Some(packet.clone())));
                }
                // Canonicalize IPv4-mapped IPv6 addresses (e.g. SS2022 on a
                // dual-stack socket produces ::ffff:x.x.x.x); without this
                // new_udp_socket picks AF_INET6 with bind_addr 0.0.0.0 →
                // EINVAL.
                if let crate::session::SocksAddr::Ip(addr) = &mut packet.dst_addr {
                    *addr = addr.to_canonical();
                }

                let mode = RunMode::load(&mode);
                let key = RouteKey {
                    src_addr: packet.src_addr.clone().must_into_socket_addr(),
                    dst_addr: packet.dst_addr.clone(),
                    inbound_user: packet.inbound_user.clone(),
                };
                let flow_started = std::time::Instant::now();
                // Resolved on every packet: a fake IP can be reassigned to
                // another domain while a flow is cached.
                let Some(dest) = reverse_lookup(&resolver, &packet.dst_addr).await
                else {
                    let resolution_error = ProxyError::TargetResolution;
                    if failed_destinations.len() < 128
                        && failed_destinations.insert(packet.dst_addr.clone())
                    {
                        let diagnostics =
                            ConnectDiagnostics::with_start(flow_started);
                        diagnostics.record_event_at(
                            ConnectStageName::InboundDatagramReceived,
                            flow_started,
                            ConnectStageOutcome::Success,
                            None,
                        );
                        diagnostics.record_failure(
                            ConnectStageName::DestinationResolution,
                            flow_started,
                            &resolution_error,
                        );
                        let mut failed_session = sess.clone();
                        failed_session.network = Network::Udp;
                        failed_session.source = key.src_addr.to_canonical();
                        failed_session.destination = packet.dst_addr.clone();
                        failed_session.connect_diagnostics = diagnostics;
                        manager.record_failed_connection(
                            &failed_session,
                            &resolution_error,
                        );
                    }
                    debug!("failed to resolve destination {}", packet.dst_addr);
                    continue;
                };
                if let Some(route) = routes.get(&key, mode, &dest) {
                    send(route, packet).await;
                    continue;
                }
                let flow = (key, dest, mode);
                if let Some(packets) = waiting.get_mut(&flow) {
                    if packets.len() < ROUTING_QUEUE {
                        packets.push(packet);
                    }
                    continue;
                }
                let diagnostics = ConnectDiagnostics::with_start(flow_started);
                diagnostics.record_event_at(
                    ConnectStageName::InboundDatagramReceived,
                    flow_started,
                    ConnectStageOutcome::Success,
                    None,
                );
                diagnostics.record_success(
                    ConnectStageName::DestinationResolution,
                    flow_started,
                );
                let (key, dest, _) = flow.clone();
                let mut route = Box::pin(route_udp_flow(
                    &sess,
                    diagnostics,
                    key,
                    dest,
                    mode,
                    &router,
                    &resolver,
                    &default_interface,
                    proxy.as_deref(),
                ));
                // Most rules need no lookup, so they never take a place here.
                if let Some((key, route)) = route.as_mut().now_or_never() {
                    send(&route, packet).await;
                    routes.insert(key, route);
                } else if waiting.len() < ROUTING_MAX {
                    waiting.insert(flow, vec![packet]);
                    routing.push(route);
                } else {
                    debug!("too many udp flows wait for a route, dropping packet");
                }
            }

            trace!("UDP session local -> remote finished for {}", sess);
        };

        let replies = async move {
            while let Some(packet) = remote_receiver_r.recv().await {
                match local_w.send(packet).await {
                    Ok(_) => {}
                    Err(err) if is_sink_closed(&err) => {
                        warn!(
                            "local udp sink closed for {}: {}",
                            reply_session, err
                        );
                        break;
                    }
                    Err(err) => {
                        error!("failed to send packet to local: {}", err);
                    }
                }
            }
            trace!("UDP session remote -> local finished for {}", reply_session);
        };
        async move {
            tokio::join!(forward, replies);
        }
    }
}

async fn select_outbound<'a>(
    sess: &mut Session,
    mode: RunMode,
    router: &'a ArcRouter,
    mgr: &ThreadSafeOutboundManager,
    default_interface: &SharedOutboundInterface,
    proxy: Option<&str>,
) -> Option<(String, AnyOutboundHandler, Option<&'a RuleEntry>)> {
    let (outbound_name, rule) =
        route_session(sess, mode, router, default_interface, proxy).await;
    let handler = outbound_handler(mgr, &outbound_name, proxy.is_some()).await?;
    Some((outbound_name, handler, rule))
}

/// Picks the outbound name (and matching rule) for `sess`, applying the
/// rule's interface binding.
pub(crate) async fn route_session<'a>(
    sess: &mut Session,
    mode: RunMode,
    router: &'a ArcRouter,
    default_interface: &SharedOutboundInterface,
    proxy: Option<&str>,
) -> (String, Option<&'a RuleEntry>) {
    let (outbound_name, rule) = match (proxy, mode) {
        (Some(name), _) => (name, None),
        (None, RunMode::Global) => (PROXY_GLOBAL, None),
        (None, RunMode::Rule) => router.match_route(sess).await,
        (None, RunMode::Direct) => (PROXY_DIRECT, None),
    };

    if let Some(interface) = rule.and_then(|rule| rule.interface()) {
        match get_interface_by_name(interface) {
            Some(iface) => sess.iface = Some(iface),
            None => warn!(
                "rule-selected interface `{}` was not found; using the default \
                 interface",
                interface
            ),
        }
    }
    // A TUN generation owns its binding, including an unbound snapshot.
    // The shared default can still belong to the previous runtime during
    // reload.
    if sess.iface.is_none() && sess.typ != crate::session::Type::Tun {
        sess.iface = default_interface.read().await.clone();
    }
    let outbound_name = outbound_name.to_string();

    debug!("dispatching {} to {}[{}]", sess, outbound_name, mode);

    (outbound_name, rule)
}

/// Looks up the handler for `outbound_name`; an unknown name falls back to
/// DIRECT unless it is a tunnel's fixed proxy.
pub(crate) async fn outbound_handler(
    mgr: &ThreadSafeOutboundManager,
    outbound_name: &str,
    tunnel: bool,
) -> Option<AnyOutboundHandler> {
    match mgr.get_outbound(outbound_name).await {
        Some(h) => Some(h),
        None if tunnel => {
            warn!("tunnel proxy {outbound_name} is unavailable");
            None
        }
        None => {
            debug!("unknown rule: {}, fallback to direct", outbound_name);
            mgr.get_outbound(PROXY_DIRECT).await
        }
    }
}

/// `handler` and the members selected below it. Ends at a plain outbound or at
/// a group that picks its member on connect.
async fn active_chain(handler: &AnyOutboundHandler) -> Vec<AnyOutboundHandler> {
    let mut chain = vec![];
    let mut next = Some(handler.clone());
    while let Some(handler) = next {
        next = match handler.try_as_group_handler() {
            Some(group) => group.get_active_proxy().await,
            None => None,
        };
        chain.push(handler);
    }
    chain
}

/// Every handler that is fixed before connecting through `handler`: its active
/// chain and those of relay hops.
async fn handlers_in_use(handler: &AnyOutboundHandler) -> Vec<AnyOutboundHandler> {
    let mut used = vec![];
    let mut pending = vec![handler.clone()];
    while let Some(handler) = pending.pop() {
        used.extend(active_chain(&handler).await);
        if let Some(last) = used.last()
            && matches!(last.proto(), OutboundType::Relay)
            && let Some(relay) = last.try_as_group_handler()
        {
            pending.extend_from_slice(&relay.get_proxies().await);
        }
    }
    used
}

/// Which destinations may share a UDP association through `handler`. A group
/// that picks its member on connect is as limited as its most limited member.
async fn udp_sharing(handler: &AnyOutboundHandler) -> UdpSharing {
    let mut sharing = UdpSharing::All;
    let mut pending = vec![handler.clone()];
    while let Some(handler) = pending.pop() {
        let Some(handler) = active_chain(&handler).await.pop() else {
            continue;
        };
        let Some(group) = handler.try_as_group_handler() else {
            sharing = sharing.max(handler.udp_sharing());
            if sharing == UdpSharing::None {
                break;
            }
            continue;
        };
        let members = group.get_proxies().await;
        if !matches!(handler.proto(), OutboundType::Relay) {
            pending.extend_from_slice(&members);
            continue;
        }
        // Only the last hop of a relay sees the destination, but DIRECT passes
        // it on to the hop before.
        for hop in members.iter().rev() {
            let Some(hop) = active_chain(hop).await.pop() else {
                continue;
            };
            let may_be_direct = matches!(hop.proto(), OutboundType::Direct)
                || hop.try_as_group_handler().is_some();
            pending.push(hop);
            if !may_be_direct {
                break;
            }
        }
    }
    sharing
}

/// Builds the session for a new UDP flow and routes it. `dest` is the
/// flow's logical destination (fake IPs reversed to their domain).
#[allow(clippy::too_many_arguments)]
async fn route_udp_flow(
    base: &Session,
    diagnostics: ConnectDiagnostics,
    flow: RouteKey,
    dest: SocksAddr,
    mode: RunMode,
    router: &ArcRouter,
    resolver: &ThreadSafeDNSResolver,
    default_interface: &SharedOutboundInterface,
    proxy: Option<&str>,
) -> (RouteKey, CachedRoute) {
    let mut sess = base.clone();
    sess.network = Network::Udp;
    sess.connect_diagnostics = diagnostics;
    if let crate::session::SocksAddr::Ip(addr) = &flow.dst_addr {
        sess.resolved_ip = Some(addr.ip());
    }

    // IP rules must not match a fake IP: fake IPv6 ranges usually
    // sit inside the fc00::/7 block that LAN rules cover.
    if dest.is_domain() && resolver.fake_ip_enabled() {
        sess.resolved_ip = None;
    }

    // Canonicalize IPv4-mapped IPv6 source addresses (e.g. a
    // client connecting via IPv4 on a dual-stack inbound socket
    // appears as ::ffff:x.x.x.x).  Without canonicalization,
    // direct/mod.rs sees sess.source.is_ipv4() == false and picks
    // bind_addr=:: while family_hint picks AF_INET for the
    // destination — binding an AF_INET socket to [::]:0 fails with
    // EAFNOSUPPORT (os error 97), silently dropping all UDP
    // replies.
    sess.source = flow.src_addr.to_canonical();
    sess.destination = dest.clone();
    sess.inbound_user = flow.inbound_user.clone();

    let route_started = std::time::Instant::now();
    let (outbound_name, rule) =
        route_session(&mut sess, mode, router, default_interface, proxy).await;
    sess.connect_diagnostics
        .record_success(ConnectStageName::RouteSelection, route_started);
    let rule = rule.and_then(|rule| router.rule_index(rule));
    let route = CachedRoute {
        mode,
        outbound_name,
        dest,
        sess,
        rule,
        created: Instant::now(),
    };
    (flow, route)
}

/// Connects a new UDP association and relays it until it ends. Runs in its
/// own task so the connect never delays other flows.
#[allow(clippy::too_many_arguments)]
async fn connect_udp_association(
    handler: AnyOutboundHandler,
    mut sess: Session,
    resolver: ThreadSafeDNSResolver,
    manager: Arc<Manager>,
    dial_failures: DialFailures,
    rule: Option<(ArcRouter, usize)>,
    forwarder: PacketReceiver,
    replies: tokio::sync::mpsc::Sender<UdpPacket>,
    activity: Activity,
) {
    debug!("building {} outbound datagram connecting", sess);
    sess.quality_run = manager.proxy_quality().run();
    sess.record_proxy_attempt(handler.as_ref());
    let association_result = sess
        .connect_diagnostics
        .timed(
            ConnectStageName::UdpAssociation,
            handler.connect_datagram(&sess, resolver.clone()),
        )
        .await;
    let outbound = match association_result {
        Ok(v) => v,
        Err(err) => {
            activity.fail();
            error!("failed to connect outbound: {}", err);
            let failure = manager.record_failed_connection(&sess, &err);
            let rule = rule
                .as_ref()
                .and_then(|(router, index)| router.rule_at(*index));
            dial_failures.record(
                &sess,
                handler.name(),
                rule.map(|r| r.matcher()),
                &err,
                failure,
            );
            return;
        }
    };
    debug!("{} outbound datagram connected", sess);

    let rule = rule
        .as_ref()
        .and_then(|(router, index)| router.rule_at(*index));
    let (tracker, closed) = Tracker::new(
        outbound.chain,
        manager,
        sess.clone(),
        rule.map(|r| r.matcher()),
    );

    let real_sources = outbound.real_sources;
    let keep_ips = real_sources && !resolver.fake_ip_enabled();
    let (remote_w, remote_r) = outbound.io.split();
    tokio::select! {
        biased;
        _ = closed => {}
        _ = relay_udp_session(
            remote_w, remote_r, forwarder, replies, sess, activity, tracker,
            real_sources,
            keep_ips,
        ) => {}
    }
}

// helper function to resolve the destination address
// if the destination is an IP address, check if it's a fake IP
// or look for cached IP
// if the destination is a domain name, don't resolve

/// Bounds the tables that map replies back, for long-lived sessions with many
/// destinations.
const ORIG_MAP_MAX: usize = 256;

/// Finds the replies of a domain behind a fake IP: the proxy gives their real
/// IP, which nothing else tells us. Only while it is the one destination whose
/// IP is unknown.
#[derive(Default)]
struct OnlyDomain {
    gave_up: bool,
    /// The domain and its fake IP.
    sent: Option<(SocksAddr, SocksAddr)>,
    real: Option<SocketAddr>,
}

impl OnlyDomain {
    fn give_up(&mut self) {
        *self = Self {
            gave_up: true,
            ..Default::default()
        };
    }

    fn sent(&mut self, domain: &SocksAddr, orig: &SocksAddr) {
        if self.gave_up {
            return;
        }
        match &self.sent {
            Some(known) if (&known.0, &known.1) == (domain, orig) => {}
            None if !orig.is_domain() => {
                self.sent = Some((domain.clone(), orig.clone()));
            }
            _ => self.give_up(),
        }
    }

    /// The fake IP if `source` is where the domain answers from. The first IP
    /// with its port is.
    fn answered(&mut self, source: SocketAddr) -> Option<&SocksAddr> {
        let (_, fake) = self.sent.as_ref()?;
        (fake.port() == source.port() && *self.real.get_or_insert(source) == source)
            .then_some(fake)
    }
}

/// Restores the source of replies: the inbound must see the address that the
/// client sent to.
struct ReplySources {
    /// Where packets went, and what the client had sent them to.
    orig_map: HashMap<SocksAddr, SocksAddr>,
    /// Best-effort fallback for proxy outbounds that do not echo dst_addr as
    /// src_addr in responses (e.g. Shadowsocks returns the real upstream IP).
    /// Only kept while the session has had a single destination: with several,
    /// an unmatched IP reply cannot be attributed and keeps its real source.
    sole_orig: Option<SocksAddr>,
    many_origs: bool,
    /// A domain source can't reach IP-only inbounds such as TUN, so it still
    /// falls back to the latest destination.
    last_orig: Option<SocksAddr>,
    /// Sent to as they are: replies from them need no mapping.
    plain: HashSet<SocksAddr>,
    only_domain: OnlyDomain,
    keep_ips: bool,
    /// The latest packet: what it was sent to, its logical destination, and
    /// whether the outbound took it. Most packets have the same.
    current: Option<(SocksAddr, SocksAddr, bool)>,
}

impl ReplySources {
    /// With `real_sources`, a reply from an unknown IP is from a third party.
    /// With `keep_ips`, packets to an IP go there: its name is only what the
    /// reverse cache has, and may change during the flow.
    fn new(real_sources: bool, keep_ips: bool) -> Self {
        let mut only_domain = OnlyDomain::default();
        if real_sources {
            only_domain.give_up();
        }
        Self {
            orig_map: HashMap::new(),
            sole_orig: None,
            many_origs: real_sources,
            last_orig: None,
            plain: HashSet::new(),
            only_domain,
            keep_ips,
            current: None,
        }
    }

    /// Addresses `packet` to its logical destination `dest`, and remembers
    /// what the client had sent it to.
    fn outgoing(&mut self, packet: &mut UdpPacket, dest: SocksAddr) {
        let known = matches!(
            &self.current,
            Some((orig, to, _)) if *orig == packet.dst_addr && *to == dest
        );
        if !known {
            self.current = Some((packet.dst_addr.clone(), dest.clone(), false));
        }
        let to = if !self.keep_ips || packet.dst_addr.is_domain() {
            dest
        } else {
            packet.dst_addr.clone()
        };
        let orig = std::mem::replace(&mut packet.dst_addr, to);
        if known {
            return;
        }
        if orig != packet.dst_addr {
            self.only_domain.sent(&packet.dst_addr, &orig);
            if !self.orig_map.contains_key(&packet.dst_addr)
                && self.orig_map.len() >= ORIG_MAP_MAX
                && let Some(k) = self.orig_map.keys().next().cloned()
            {
                self.orig_map.remove(&k);
            }
            self.orig_map.insert(packet.dst_addr.clone(), orig);
            return;
        }
        // Forget another spelling the client used before.
        if let Some(known) = self.orig_map.get_mut(&orig)
            && known.is_domain()
        {
            *known = orig.clone();
        }
        if orig.is_domain() {
            self.only_domain.give_up();
        }
        if self.plain.len() < ORIG_MAP_MAX {
            self.plain.insert(orig);
        } else if !self.plain.contains(&orig) {
            self.only_domain.give_up();
        }
    }

    /// The outbound took the latest packet. Only a destination we reached
    /// counts.
    fn sent(&mut self) {
        let Some((orig, _, sent @ false)) = &mut self.current else {
            return;
        };
        *sent = true;
        self.last_orig = Some(orig.clone());
        if !self.many_origs {
            match &self.sole_orig {
                None => self.sole_orig = Some(orig.clone()),
                Some(o) if o != orig => {
                    self.sole_orig = None;
                    self.many_origs = true;
                }
                Some(_) => {}
            }
        }
    }

    /// The source to show to the client, if not `source` itself.
    fn of(&mut self, source: &SocksAddr) -> Option<&SocksAddr> {
        self.orig_map.get(source).or_else(|| match source {
            src if self.plain.contains(src) => None,
            SocksAddr::Ip(source)
                if let Some(fake) = self.only_domain.answered(*source) =>
            {
                Some(fake)
            }
            SocksAddr::Domain(..) => {
                self.sole_orig.as_ref().or(self.last_orig.as_ref())
            }
            SocksAddr::Ip(_) if self.orig_map.is_empty() => None,
            // Proxy didn't echo dst_addr as src. A client that sent to a
            // domain can use the real address. From another port it is a third
            // party.
            SocksAddr::Ip(source) => self
                .sole_orig
                .as_ref()
                .filter(|orig| !orig.is_domain() && orig.port() == source.port()),
        })
    }
}

/// Packets that may share one flush. Replies wait meanwhile.
const MAX_BATCH: usize = 32;

/// Sends `packets` until their channel closes or the outbound can never send
/// again.
async fn send_packets<W>(
    remote: &mut W,
    mut packets: PacketReceiver,
    sources: &Mutex<ReplySources>,
    activity: &Activity,
    tracker: &Tracker,
) where
    W: futures::Sink<UdpPacket, Error = std::io::Error> + Unpin,
{
    // `taken` is the size of the packet that `result` is about. Returns whether
    // the outbound can still send.
    let settle = |result: std::io::Result<()>, taken: Option<usize>| match result {
        Ok(()) => {
            if let Some(len) = taken {
                tracker.upload(len);
                sources.lock().ignore_poison().sent();
            }
            true
        }
        // End the session so the next packet reconnects instead of failing
        // here until the NAT entry times out.
        Err(err) if is_sink_closed(&err) => {
            warn!("outbound udp sink closed, ending session: {err}");
            false
        }
        Err(err) => {
            warn!("failed to send packet to remote: {err:?}");
            true
        }
    };
    while let Some(first) = packets.recv().await {
        let mut next = Some(first);
        let mut taken = None;
        for _ in 0..MAX_BATCH {
            let Some((mut packet, dest)) = next.or_else(|| packets.try_recv().ok())
            else {
                break;
            };
            next = None;
            activity.touch();
            // This finishes the packet before. If that one failed, this one
            // still gets its turn.
            let mut ready = false;
            for _ in 0..2 {
                let result = poll_fn(|cx| remote.poll_ready_unpin(cx)).await;
                ready = result.is_ok();
                if !settle(result, taken.take()) {
                    return;
                }
                if ready {
                    break;
                }
            }
            if !ready {
                continue;
            }
            sources.lock().ignore_poison().outgoing(&mut packet, dest);
            let len = packet.data.len();
            match remote.start_send_unpin(packet) {
                Ok(()) => taken = Some(len),
                result => {
                    if !settle(result, None) {
                        return;
                    }
                }
            }
        }
        // A failed packet can leave the one after it unsent.
        for _ in 0..2 {
            let result = remote.flush().await;
            let flushed = result.is_ok();
            if !settle(result, taken.take()) {
                return;
            }
            if flushed {
                break;
            }
        }
    }
}

/// Per-session relay task. Returns when the outbound stream ends, the
/// session's forwarder is closed, or the outbound sink can never send again.
/// See [`ReplySources::new`] for `real_sources` and `keep_ips`.
#[allow(clippy::too_many_arguments)]
async fn relay_udp_session<W, R>(
    mut remote_w: W,
    mut remote_r: R,
    remote_forwarder: PacketReceiver,
    remote_receiver_w: tokio::sync::mpsc::Sender<UdpPacket>,
    sess: Session,
    activity: Activity,
    tracker: Tracker,
    real_sources: bool,
    keep_ips: bool,
) where
    W: futures::Sink<UdpPacket, Error = std::io::Error> + Unpin + Send + 'static,
    R: futures::Stream<Item = UdpPacket> + Unpin,
{
    let sources = Mutex::new(ReplySources::new(real_sources, keep_ips));
    let replies = async {
        while let Some(mut packet) = remote_r.next().await {
            tracker.response_received();
            tracker.download(packet.data.len());
            // Replies keep the association alive too: a flow that only
            // receives (server push, a download over QUIC) is not idle.
            activity.touch();
            if let Some(orig) = sources.lock().ignore_poison().of(&packet.src_addr) {
                packet.src_addr = orig.clone();
            }
            packet.dst_addr = sess.source.into();
            trace!("UDP NAT for packet: {:?}, session: {}", packet, sess);
            // The receiver only goes away with the inbound session, so a
            // failed send is final.
            if let Err(err) = remote_receiver_w.send(packet).await {
                warn!("inbound udp session gone, ending {sess}: {err}");
                break;
            }
        }
    };
    // Apart, so that a congested outbound does not hold up replies.
    tokio::select! {
        _ = send_packets(
            &mut remote_w, remote_forwarder, &sources, &activity, &tracker,
        ) => {}
        _ = replies => {}
    }
    // The forwarder is closed by now, so the next packet for this flow sees the
    // session as dead and reconnects at once.
    // Best effort: let stream-based outbounds send FIN / close_notify instead
    // of just dropping the connection. Detached, because the reconnect aborts
    // this task (and would cancel the close with it).
    tokio::spawn(async move {
        let _ = tokio::time::timeout(Duration::from_secs(1), remote_w.close()).await;
    });
}

pub(crate) async fn reverse_lookup(
    resolver: &Arc<dyn ClashResolver>,
    dst: &SocksAddr,
) -> Option<SocksAddr> {
    let (host, port) = match dst {
        SocksAddr::Ip(addr) => {
            let ip = addr.ip();
            let host = if resolver.fake_ip_enabled() {
                if !resolver.is_fake_ip_range(ip).await {
                    return Some(dst.clone());
                }
                trace!("looking up fake ip: {ip}");
                let host = resolver.reverse_lookup(ip).await;
                if host.is_none() {
                    debug!("failed to reverse lookup fake ip: {ip}");
                    return None;
                }
                host
            } else {
                trace!("looking up resolve cache ip: {ip}");
                resolver.cached_for(ip).await
            };
            let Some(host) = host else {
                return Some(dst.clone());
            };
            (normalize_domain(&host), addr.port())
        }
        SocksAddr::Domain(host, port) => (normalize_domain(host), *port),
    };
    (host, port)
        .try_into()
        .inspect_err(|e| error!("invalid destination domain in {dst}: {e}"))
        .ok()
}

/// How long a UDP association may go without a packet in either direction
/// before it is closed. Matches mihomo's UDP NAT timeout; QUIC and other UDP
/// protocols commonly keep alive at 15-30 s, so anything near that range
/// tears down idle-but-live flows.
const UDP_SESSION_TIMEOUT: Duration = Duration::from_secs(60);
/// How often idle associations are swept.
const UDP_SESSION_SWEEP: Duration = Duration::from_secs(10);
/// Packets queued per association, including while it is still connecting.
/// A full queue drops the packet rather than wait for the outbound.
const UDP_SESSION_QUEUE: usize = 256;
/// Associations one client socket may have through an outbound that needs one
/// per destination: each can be a TCP connection of its own.
const UDP_SESSION_MAX_DESTINATIONS: usize = 256;
/// New flows of an inbound session that may wait for DNS at a time.
const ROUTING_MAX: usize = 256;
/// A flow to an outbound that fails to connect must not dial it again for
/// every packet.
const UDP_RETRY_INTERVAL: Duration = Duration::from_secs(1);
/// Packets kept per flow while it waits for its route.
const ROUTING_QUEUE: usize = 32;
/// Routing decisions cached per inbound session.
const ROUTE_CACHE_MAX: usize = 1024;
/// How long a routing decision is reused, counted from when it was made.
/// Use does not extend it, so rule-provider updates, recovered DNS lookups and
/// interfaces that come up later take effect within this window.
const ROUTE_CACHE_TTL: Duration = Duration::from_secs(10);

type OutboundPacketSender = tokio::sync::mpsc::Sender<(UdpPacket, SocksAddr)>;
type PacketReceiver = tokio::sync::mpsc::Receiver<(UdpPacket, SocksAddr)>;

/// Last time a packet crossed an association, in either direction. Shared
/// between the relay task, which records it, and the idle sweeper.
#[derive(Clone)]
struct Activity {
    since: Instant,
    last_ms: Arc<AtomicU64>,
    /// The outbound could not connect.
    failed: Arc<AtomicBool>,
}

impl Activity {
    fn new() -> Self {
        Self {
            since: Instant::now(),
            last_ms: Arc::new(AtomicU64::new(0)),
            failed: Default::default(),
        }
    }

    fn touch(&self) {
        let ms = u64::try_from(self.since.elapsed().as_millis()).unwrap_or(u64::MAX);
        self.last_ms.store(ms, Ordering::Relaxed);
    }

    fn fail(&self) {
        self.touch();
        self.failed.store(true, Ordering::Relaxed);
    }

    fn failed_lately(&self) -> bool {
        self.failed.load(Ordering::Relaxed) && self.idle() < UDP_RETRY_INTERVAL
    }

    fn idle(&self) -> Duration {
        // Read the clock first: a `touch` after it can only shorten the
        // result, never inflate it.
        let now = self.since.elapsed();
        let last = Duration::from_millis(self.last_ms.load(Ordering::Relaxed));
        now.saturating_sub(last)
    }
}

/// Identifies a UDP flow within an inbound session.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct RouteKey {
    src_addr: SocketAddr,
    dst_addr: SocksAddr,
    inbound_user: Option<String>,
}

/// Routing decision for a flow. `sess` is only used to connect a new
/// association.
struct CachedRoute {
    mode: RunMode,
    outbound_name: String,
    /// Logical destination (fake IPs reversed to their domain).
    dest: SocksAddr,
    sess: Session,
    /// Index of the matched rule in the router.
    rule: Option<usize>,
    created: Instant,
}

impl CachedRoute {
    fn expired(&self) -> bool {
        self.created.elapsed() >= ROUTE_CACHE_TTL
    }
}

/// Per-session cache of routing decisions, so the rule pipeline (and its DNS
/// lookups) runs at most once per flow every `ROUTE_CACHE_TTL` rather than
/// once per packet. An entry is dropped when it expires, on a run-mode change,
/// and when the flow's destination now resolves differently (a reassigned
/// fake IP).
#[derive(Default)]
struct RouteCache(HashMap<RouteKey, CachedRoute>);

impl RouteCache {
    fn get(
        &self,
        key: &RouteKey,
        mode: RunMode,
        dest: &SocksAddr,
    ) -> Option<&CachedRoute> {
        self.0
            .get(key)
            .filter(|r| r.mode == mode && r.dest == *dest && !r.expired())
    }

    fn insert(&mut self, key: RouteKey, route: CachedRoute) {
        if self.0.len() >= ROUTE_CACHE_MAX && !self.0.contains_key(&key) {
            self.0.retain(|_, r| !r.expired());
            if self.0.len() >= ROUTE_CACHE_MAX {
                self.0.clear();
            }
        }
        self.0.insert(key, route);
    }
}

struct TimeoutUdpSessionManager {
    map: Arc<RwLock<OutboundHandleMap>>,

    cleaner: Option<JoinHandle<()>>,
}

impl Drop for TimeoutUdpSessionManager {
    fn drop(&mut self) {
        trace!("dropping timeout udp session manager");
        if let Some(x) = self.cleaner.take() {
            x.abort()
        }
    }
}

impl TimeoutUdpSessionManager {
    fn new() -> Self {
        let map = Arc::new(RwLock::new(OutboundHandleMap::new()));

        let map_cloned = map.clone();

        let cleaner = tokio::spawn(async move {
            trace!("timeout udp session cleaner scanning");
            let mut interval = tokio::time::interval(UDP_SESSION_SWEEP);

            loop {
                interval.tick().await;
                trace!("timeout udp session cleaner ticking");

                let mut g = map_cloned.write().await;
                let mut alived = 0;
                let mut expired = 0;
                g.0.retain(|k, val| {
                    let alive = val.activity.failed_lately()
                        || !val.sender.is_closed()
                            && val.activity.idle() < UDP_SESSION_TIMEOUT;
                    if !alive {
                        expired += 1;
                        trace!("udp session expired: {:?}", k);
                        val.rw_handle.abort();
                    } else {
                        alived += 1;
                    }
                    alive
                });
                trace!(
                    "timeout udp session cleaner finished, alived: {}, expired: {}",
                    alived, expired
                );
            }
        });

        Self {
            map,

            cleaner: Some(cleaner),
        }
    }

    /// Queues `item` on the client's shared association (`shared_key`) or on
    /// its own one for this destination, starting one with `start` when there
    /// is neither. `sharing` says which kind to start. Never waits
    /// for the outbound: `start` must spawn the connect, packets queue while it
    /// runs, and a full queue drops the packet.
    async fn dispatch(
        &self,
        shared_key: OutboundHandleKey,
        handlers: UdpSessionHandlers,
        item: (UdpPacket, SocksAddr),
        sharing: impl Future<Output = UdpSharing>,
        start: impl FnOnce(PacketReceiver, Activity) -> JoinHandle<()>,
    ) {
        let own_key = || OutboundHandleKey {
            destination: Some(item.1.clone()),
            ..shared_key.clone()
        };
        let live = {
            let map = self.map.read().await;
            map.get_live_sender(&shared_key, &handlers, &item.1)
                .or_else(|| map.get_live_sender(&own_key(), &handlers, &item.1))
        };
        let sender = if let Some(sender) = live {
            sender
        } else {
            let own_key = own_key();
            let sharing = sharing.await;
            let mut map = self.map.write().await;
            if map.failed_lately(&shared_key, &handlers)
                || map.failed_lately(&own_key, &handlers)
            {
                debug!("outbound udp session just failed, dropping packet");
                return;
            }
            map.evict_stale(&shared_key, &handlers);
            match map
                .get_live_sender(&shared_key, &handlers, &item.1)
                .or_else(|| map.get_live_sender(&own_key, &handlers, &item.1))
                .or_else(|| map.take_domain(&shared_key, &item.1))
            {
                Some(sender) => sender,
                None => {
                    // A shared one that is left has another domain.
                    let key = if sharing == UdpSharing::None
                        || map.0.contains_key(&shared_key)
                    {
                        map.make_room(&own_key);
                        own_key
                    } else {
                        shared_key
                    };
                    let (sender, forwarder) =
                        tokio::sync::mpsc::channel(UDP_SESSION_QUEUE);
                    let activity = Activity::new();
                    let rw_handle = start(forwarder, activity.clone());
                    trace!("starting outbound udp session {key:?}");
                    map.0.insert(
                        key,
                        OutboundHandleVal {
                            handlers,
                            rw_handle,
                            sender: sender.clone(),
                            activity,
                            one_domain: sharing == UdpSharing::OneDomain,
                            domain: item.1.is_domain().then(|| item.1.clone()),
                        },
                    );
                    sender
                }
            }
        };
        match sender.try_send(item) {
            Ok(()) => {}
            Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
                debug!("outbound udp session queue full, dropping packet");
            }
            // The association ended after the lookup; the next packet
            // reconnects.
            Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => {
                debug!("outbound udp session closed, dropping packet");
            }
        }
    }
}

/// Key identifying a unique UDP NAT session.
/// Scoped to (outbound, client source) — one socket per client, full cone NAT.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct OutboundHandleKey {
    outbound_name: String,
    src_addr: SocketAddr,
    /// Set when the destination could not use the shared association, see
    /// [`UdpSharing`].
    destination: Option<SocksAddr>,
    /// Index of the interface the outbound socket is bound to. Flows routed
    /// through different interfaces must not share a socket.
    iface: Option<u32>,
}

impl OutboundHandleKey {
    fn same_client(&self, other: &Self) -> bool {
        self.src_addr == other.src_addr && self.outbound_name == other.outbound_name
    }
}

// A provider refresh can replace an outbound or a group's active member under
// the same name. Weak references identify those instances without keeping them
// alive.
struct UdpSessionHandlers(Vec<Weak<dyn OutboundHandler>>);

impl UdpSessionHandlers {
    fn new(handlers: &[AnyOutboundHandler]) -> Self {
        Self(handlers.iter().map(Arc::downgrade).collect())
    }

    fn matches(&self, other: &Self) -> bool {
        self.0.len() == other.0.len()
            && self.0.iter().zip(&other.0).all(|(a, b)| a.ptr_eq(b))
    }
}

struct OutboundHandleVal {
    handlers: UdpSessionHandlers,
    /// Connects, then handles both local→remote and remote→local; owns
    /// orig_map.
    rw_handle: JoinHandle<()>,
    sender: OutboundPacketSender,
    activity: Activity,
    /// It may send to `domain` only, see [`UdpSharing::OneDomain`].
    one_domain: bool,
    domain: Option<SocksAddr>,
}

struct OutboundHandleMap(HashMap<OutboundHandleKey, OutboundHandleVal>);

impl OutboundHandleMap {
    fn new() -> Self {
        Self(HashMap::new())
    }

    /// The sender of a live association for `key` that may send to
    /// `destination`; never evicts.
    fn get_live_sender(
        &self,
        key: &OutboundHandleKey,
        handlers: &UdpSessionHandlers,
        destination: &SocksAddr,
    ) -> Option<OutboundPacketSender> {
        self.0
            .get(key)
            .filter(|val| !val.sender.is_closed() && val.handlers.matches(handlers))
            .filter(|val| {
                !val.one_domain
                    || !destination.is_domain()
                    || val.domain.as_ref() == Some(destination)
            })
            .map(|val| val.sender.clone())
    }

    fn failed_lately(
        &self,
        key: &OutboundHandleKey,
        handlers: &UdpSessionHandlers,
    ) -> bool {
        self.0.get(key).is_some_and(|val| {
            val.activity.failed_lately() && val.handlers.matches(handlers)
        })
    }

    /// Makes `domain` the one domain of the association for `key`, unless it
    /// has one. Stale associations must be gone.
    fn take_domain(
        &mut self,
        key: &OutboundHandleKey,
        domain: &SocksAddr,
    ) -> Option<OutboundPacketSender> {
        let val = self.0.get_mut(key).filter(|val| val.domain.is_none())?;
        val.domain = Some(domain.clone());
        Some(val.sender.clone())
    }

    /// Ends this client's associations that are closed or were opened through
    /// handlers no longer in use. Keeps recent failures.
    fn evict_stale(
        &mut self,
        client: &OutboundHandleKey,
        handlers: &UdpSessionHandlers,
    ) {
        self.0.retain(|key, val| {
            let keep = !key.same_client(client)
                || val.handlers.matches(handlers)
                    && (!val.sender.is_closed() || val.activity.failed_lately());
            if !keep {
                trace!("evicting stale outbound udp session {key:?}");
                val.rw_handle.abort();
            }
            keep
        });
    }

    /// Ends this client's longest idle association when it has
    /// `UDP_SESSION_MAX_DESTINATIONS` of them.
    fn make_room(&mut self, client: &OutboundHandleKey) {
        let own = || self.0.iter().filter(|(key, _)| key.same_client(client));
        if own().count() < UDP_SESSION_MAX_DESTINATIONS {
            return;
        }
        let idlest = own()
            .max_by_key(|(_, val)| val.activity.idle())
            .map(|(key, _)| key.clone());
        if let Some(val) = idlest.and_then(|key| self.0.remove(&key)) {
            val.rw_handle.abort();
        }
    }
}

impl Drop for OutboundHandleMap {
    fn drop(&mut self) {
        trace!(
            "dropping inner outbound handle map that has {} sessions",
            self.0.len()
        );
        for (_, val) in self.0.drain() {
            val.rw_handle.abort();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::def::DNSMode;
    use anyhow::Context as _;

    #[test]
    fn relay_buffer_size_defaults_per_target_and_keeps_explicit() {
        assert_eq!(relay_buffer_size(None, true), 16 * 1024);
        assert_eq!(relay_buffer_size(None, false), 64 * 1024);
        for ios in [true, false] {
            assert_eq!(relay_buffer_size(Some(32 * 1024), ios), 32 * 1024);
            assert_eq!(relay_buffer_size(Some(64 * 1024), ios), 64 * 1024);
        }
    }

    fn src() -> SocketAddr {
        "127.0.0.1:40000".parse().unwrap()
    }

    fn udp_key() -> OutboundHandleKey {
        OutboundHandleKey {
            outbound_name: "proxy".to_owned(),
            src_addr: src(),
            destination: None,
            iface: None,
        }
    }

    fn association(
        handlers: UdpSessionHandlers,
        rw_handle: JoinHandle<()>,
        sender: OutboundPacketSender,
    ) -> OutboundHandleVal {
        OutboundHandleVal {
            handlers,
            rw_handle,
            sender,
            activity: Activity::new(),
            one_domain: false,
            domain: None,
        }
    }

    fn outbound(name: &str) -> AnyOutboundHandler {
        Arc::new(crate::proxy::direct::Handler::new(name))
    }

    #[tokio::test]
    async fn closed_udp_session_is_evicted_for_reconnect() {
        let mut map = OutboundHandleMap::new();
        let (tx, rx) = tokio::sync::mpsc::channel::<(UdpPacket, SocksAddr)>(4);
        let handle = tokio::spawn(async {});
        let handler = outbound("proxy");
        let route = || UdpSessionHandlers::new(std::slice::from_ref(&handler));
        map.0.insert(udp_key(), association(route(), handle, tx));

        // Receiver alive: the cached sender is reused.
        map.evict_stale(&udp_key(), &route());
        assert!(
            map.get_live_sender(&udp_key(), &route(), &packet().1)
                .is_some()
        );

        // Receiver dropped (its rw_handle ended): the entry is evicted so the
        // caller rebuilds the association instead of writing to a dead channel.
        drop(rx);
        assert!(
            map.get_live_sender(&udp_key(), &route(), &packet().1)
                .is_none()
        );
        map.evict_stale(&udp_key(), &route());
        assert!(map.0.is_empty());
    }

    #[tokio::test]
    async fn live_udp_session_tracks_the_active_group_member() {
        let mut map = OutboundHandleMap::new();
        let (tx, _rx) = tokio::sync::mpsc::channel::<(UdpPacket, SocksAddr)>(4);
        let handle = tokio::spawn(async {});
        let group = outbound("group");
        let member = outbound("proxy");
        let route = |member: &AnyOutboundHandler| {
            UdpSessionHandlers::new(&[group.clone(), member.clone()])
        };
        map.0
            .insert(udp_key(), association(route(&member), handle, tx));

        // Also ends the associations for single destinations.
        let (tx, _rx) = tokio::sync::mpsc::channel::<(UdpPacket, SocksAddr)>(4);
        let own_key = OutboundHandleKey {
            destination: Some(packet().1),
            ..udp_key()
        };
        let handle = tokio::spawn(async {});
        map.0
            .insert(own_key, association(route(&member), handle, tx));

        map.evict_stale(&udp_key(), &route(&member));
        assert_eq!(map.0.len(), 2);
        let replacement = outbound("proxy");
        map.evict_stale(&udp_key(), &route(&replacement));
        assert!(map.0.is_empty());
    }

    /// Sink that fails every send with `err` and counts close calls.
    struct FailingSink {
        closed_marker: bool,
        sends: usize,
        closes: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    }

    impl futures::Sink<UdpPacket> for FailingSink {
        type Error = std::io::Error;

        fn poll_ready(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }

        fn start_send(
            mut self: std::pin::Pin<&mut Self>,
            _: UdpPacket,
        ) -> std::io::Result<()> {
            self.sends += 1;
            let kind = std::io::ErrorKind::ConnectionReset;
            Err(if self.closed_marker {
                crate::proxy::datagram::sink_closed(kind, "stream reset")
            } else {
                std::io::Error::new(kind, "transient")
            })
        }

        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }

        fn poll_close(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            self.closes
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            std::task::Poll::Ready(Ok(()))
        }
    }

    fn packet() -> (UdpPacket, SocksAddr) {
        let dst: SocksAddr = "1.1.1.1:53".parse().unwrap();
        (
            UdpPacket::new(b"q".to_vec(), src().into(), dst.clone()),
            dst,
        )
    }

    fn tracker() -> Tracker {
        Tracker::new(Vec::new(), Manager::new(), Session::default(), None).0
    }

    fn spawn_relay(
        closed_marker: bool,
        tracker: Tracker,
    ) -> (
        tokio::task::JoinHandle<()>,
        tokio::sync::mpsc::Sender<(UdpPacket, SocksAddr)>,
        std::sync::Arc<std::sync::atomic::AtomicUsize>,
    ) {
        let closes = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let sink = FailingSink {
            closed_marker,
            sends: 0,
            closes: closes.clone(),
        };
        let (fwd_tx, fwd_rx) = tokio::sync::mpsc::channel(4);
        let (local_tx, _local_rx) = tokio::sync::mpsc::channel(4);
        let sess = Session {
            source: src(),
            ..Default::default()
        };
        let handle = tokio::spawn(relay_udp_session(
            sink,
            futures::stream::pending::<UdpPacket>(),
            fwd_rx,
            local_tx,
            sess,
            Activity::new(),
            tracker,
            false,
            false,
        ));
        (handle, fwd_tx, closes)
    }

    /// A sink that can never send again ends the session, so the next packet
    /// for the flow reconnects instead of failing until the NAT entry times
    /// out.
    #[tokio::test]
    async fn dead_outbound_sink_ends_udp_session() {
        let (handle, fwd_tx, closes) = spawn_relay(true, tracker());
        fwd_tx.send(packet()).await.unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(1), handle)
            .await
            .expect("session must end once the outbound sink is dead")
            .unwrap();
        assert!(
            fwd_tx.is_closed(),
            "dispatcher must see the session as dead"
        );
        // The close runs detached; give it a moment.
        tokio::time::timeout(std::time::Duration::from_secs(1), async {
            while closes.load(std::sync::atomic::Ordering::SeqCst) == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("outbound sink closed after the session ended");
        assert_eq!(closes.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    /// Closing through the manager ends the session at once, idle or with a
    /// send that never finishes. Only packets the outbound took are counted.
    #[tokio::test]
    async fn manager_close_ends_udp_session() -> anyhow::Result<()> {
        for stuck in [false, true] {
            let (outgoing, mut sent) = tokio::sync::mpsc::channel(1);
            let (reply, incoming) = tokio::sync::mpsc::channel(1);
            let io =
                crate::proxy::datagram::ChannelDatagram::new(outgoing, incoming);
            let mut handler = crate::proxy::mocks::MockDummyOutboundHandler::new();
            handler
                .expect_identity()
                .return_const("test outbound".into());
            handler
                .expect_proto()
                .return_const(crate::proxy::OutboundType::Direct);
            handler.expect_connect_datagram().return_once(|_, _| {
                Ok(crate::proxy::Connected::new(Box::new(io), "test"))
            });

            let manager = Manager::new();
            let (forwarder, packets) = tokio::sync::mpsc::channel(4);
            let (local, mut replies) = tokio::sync::mpsc::channel(4);
            let session = tokio::spawn(connect_udp_association(
                Arc::new(handler),
                Session::default(),
                Arc::new(crate::app::dns::MockClashResolver::new()),
                manager.clone(),
                DialFailures::default(),
                None,
                packets,
                local,
                Activity::new(),
            ));
            reply
                .send(UdpPacket::new(b"reply".to_vec(), packet().1, packet().1))
                .await?;
            assert!(replies.recv().await.is_some());
            let info = manager.active_connections_snapshot().remove(0);
            let total = |n: &AtomicU64| n.load(Ordering::Relaxed);
            forwarder.send(packet()).await?;
            if stuck {
                // The relay takes it, but the outbound has no room.
                forwarder.send(packet()).await?;
            } else {
                assert!(sent.recv().await.is_some());
            }
            tokio::time::timeout(Duration::from_secs(5), async {
                while total(&info.upload_total) == 0
                    || forwarder.capacity() != forwarder.max_capacity()
                {
                    tokio::task::yield_now().await;
                }
                manager.close(info.uuid);
                session.await?;
                while !manager.active_connections_snapshot().is_empty() {
                    tokio::task::yield_now().await;
                }
                anyhow::Ok(())
            })
            .await??;
            assert!(forwarder.is_closed());
            assert_eq!(total(&info.upload_total), 1);
            assert_eq!(total(&info.download_total), 5);
        }
        Ok(())
    }

    /// Other send errors may be transient (one unreachable destination on a
    /// UDP socket); they must not tear the session down.
    #[tokio::test]
    async fn transient_send_error_keeps_udp_session() {
        let tracker = tracker();
        let info = tracker.info().clone();
        let (handle, fwd_tx, _closes) = spawn_relay(false, tracker);
        fwd_tx.send(packet()).await.unwrap();
        fwd_tx.send(packet()).await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        assert!(!handle.is_finished(), "transient error ended the session");
        assert_eq!(info.upload_total.load(Ordering::Relaxed), 0);
        assert!(!fwd_tx.is_closed());
        handle.abort();
    }

    /// Replies count as activity: a flow where only the server talks (push,
    /// a download over QUIC) must outlive the idle timeout.
    #[tokio::test(start_paused = true)]
    async fn reply_only_udp_session_stays_alive() {
        let mgr = TimeoutUdpSessionManager::new();
        let handler = outbound("proxy");
        let route = || UdpSessionHandlers::new(std::slice::from_ref(&handler));
        let (mut reply_tx, reply_rx) = futures::channel::mpsc::channel(8);
        let (local_tx, mut local_rx) = tokio::sync::mpsc::channel(8);
        let sess = Session {
            source: src(),
            ..Default::default()
        };
        mgr.dispatch(
            udp_key(),
            route(),
            packet(),
            std::future::ready(UdpSharing::All),
            |forwarder, activity| {
                let sink = futures::sink::drain().sink_map_err(
                    |e: std::convert::Infallible| -> std::io::Error { match e {} },
                );
                tokio::spawn(relay_udp_session(
                    sink,
                    reply_rx,
                    forwarder,
                    local_tx,
                    sess,
                    activity,
                    tracker(),
                    false,
                    false,
                ))
            },
        )
        .await;

        for _ in 0..10 {
            tokio::time::sleep(UDP_SESSION_TIMEOUT / 3).await;
            reply_tx.send(packet().0).await.unwrap();
            local_rx.recv().await.expect("reply relayed");
        }

        let map = mgr.map.read().await;
        let val = map.0.get(&udp_key()).expect("reply-only session expired");
        assert!(!val.rw_handle.is_finished());
    }

    #[tokio::test]
    async fn replies_pass_a_congested_outbound() -> anyhow::Result<()> {
        // Nothing takes what is sent.
        let (outgoing, _sent) = tokio::sync::mpsc::channel(1);
        let (reply, incoming) = tokio::sync::mpsc::channel(1);
        let (remote_w, remote_r) =
            crate::proxy::datagram::ChannelDatagram::new(outgoing, incoming).split();
        let (forwarder, packets) = tokio::sync::mpsc::channel(8);
        let (local, mut replies) = tokio::sync::mpsc::channel(1);
        let relay = tokio::spawn(relay_udp_session(
            remote_w,
            remote_r,
            packets,
            local,
            Session::default(),
            Activity::new(),
            tracker(),
            false,
            false,
        ));
        for _ in 0..8 {
            forwarder.send(packet()).await?;
        }
        while forwarder.capacity() == 0 {
            tokio::task::yield_now().await;
        }
        for _ in 0..3 {
            reply.send(packet().0).await?;
            tokio::time::timeout(Duration::from_secs(5), replies.recv())
                .await?
                .context("relay ended")?;
        }
        relay.abort();
        Ok(())
    }

    #[tokio::test]
    async fn queued_packets_share_a_flush() -> anyhow::Result<()> {
        #[derive(Clone, Default)]
        struct Counter {
            sent: Arc<std::sync::atomic::AtomicUsize>,
            flushed: Arc<std::sync::atomic::AtomicUsize>,
        }
        impl futures::Sink<UdpPacket> for Counter {
            type Error = std::io::Error;

            fn poll_ready(
                self: std::pin::Pin<&mut Self>,
                _: &mut std::task::Context<'_>,
            ) -> std::task::Poll<std::io::Result<()>> {
                std::task::Poll::Ready(Ok(()))
            }

            fn start_send(
                self: std::pin::Pin<&mut Self>,
                _: UdpPacket,
            ) -> std::io::Result<()> {
                self.sent.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }

            fn poll_flush(
                self: std::pin::Pin<&mut Self>,
                _: &mut std::task::Context<'_>,
            ) -> std::task::Poll<std::io::Result<()>> {
                self.flushed.fetch_add(1, Ordering::SeqCst);
                std::task::Poll::Ready(Ok(()))
            }

            fn poll_close(
                self: std::pin::Pin<&mut Self>,
                cx: &mut std::task::Context<'_>,
            ) -> std::task::Poll<std::io::Result<()>> {
                self.poll_flush(cx)
            }
        }

        let packets = MAX_BATCH + 1;
        let (forwarder, queue) = tokio::sync::mpsc::channel(packets);
        for _ in 0..packets {
            forwarder.send(packet()).await?;
        }
        drop(forwarder);
        let mut sink = Counter::default();
        send_packets(
            &mut sink,
            queue,
            &Mutex::new(ReplySources::new(false, false)),
            &Activity::new(),
            &tracker(),
        )
        .await;
        assert_eq!(sink.sent.load(Ordering::SeqCst), packets);
        assert_eq!(sink.flushed.load(Ordering::SeqCst), 2);
        Ok(())
    }

    #[tokio::test]
    async fn a_failed_send_does_not_hold_back_the_next_packet() -> anyhow::Result<()>
    {
        /// Sends a packet when flushed, and fails for an empty one.
        #[derive(Default)]
        struct Lazy {
            pending: Option<UdpPacket>,
            sent: Arc<std::sync::atomic::AtomicUsize>,
        }

        impl futures::Stream for Lazy {
            type Item = ();

            fn poll_next(
                self: std::pin::Pin<&mut Self>,
                _: &mut std::task::Context<'_>,
            ) -> std::task::Poll<Option<()>> {
                std::task::Poll::Pending
            }
        }

        impl futures::Sink<UdpPacket> for Lazy {
            type Error = std::io::Error;

            fn poll_ready(
                self: std::pin::Pin<&mut Self>,
                cx: &mut std::task::Context<'_>,
            ) -> std::task::Poll<std::io::Result<()>> {
                self.poll_flush(cx)
            }

            fn start_send(
                mut self: std::pin::Pin<&mut Self>,
                packet: UdpPacket,
            ) -> std::io::Result<()> {
                self.pending = Some(packet);
                Ok(())
            }

            fn poll_flush(
                mut self: std::pin::Pin<&mut Self>,
                _: &mut std::task::Context<'_>,
            ) -> std::task::Poll<std::io::Result<()>> {
                std::task::Poll::Ready(match self.pending.take() {
                    Some(packet) if packet.data.is_empty() => {
                        Err(std::io::Error::other("unreachable"))
                    }
                    Some(_) => {
                        self.sent.fetch_add(1, Ordering::SeqCst);
                        Ok(())
                    }
                    None => Ok(()),
                })
            }

            fn poll_close(
                self: std::pin::Pin<&mut Self>,
                cx: &mut std::task::Context<'_>,
            ) -> std::task::Poll<std::io::Result<()>> {
                self.poll_flush(cx)
            }
        }

        let (forwarder, queue) = tokio::sync::mpsc::channel(2);
        let (mut bad, dest) = packet();
        bad.data = Default::default();
        forwarder.send((bad, dest)).await?;
        forwarder.send(packet()).await?;
        drop(forwarder);
        let sink = Lazy::default();
        let sent = sink.sent.clone();
        let (mut sink, _stream) = futures::StreamExt::split(sink);
        send_packets(
            &mut sink,
            queue,
            &Mutex::new(ReplySources::new(false, false)),
            &Activity::new(),
            &tracker(),
        )
        .await;
        assert_eq!(sent.load(Ordering::SeqCst), 1);
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn a_failed_udp_connect_is_not_repeated_for_every_packet()
    -> anyhow::Result<()> {
        // Fails just before a sweep.
        const CONNECT: Duration =
            UDP_SESSION_SWEEP.saturating_sub(Duration::from_millis(500));
        let mgr = TimeoutUdpSessionManager::new();
        let handler = outbound("proxy");
        let dials = std::cell::Cell::new(0);
        let dests: [SocksAddr; 2] = ["1.1.1.1:53".parse()?, "8.8.8.8:53".parse()?];
        let send = async |dests: &[SocksAddr]| {
            for dest in dests {
                mgr.dispatch(
                    udp_key(),
                    UdpSessionHandlers::new(std::slice::from_ref(&handler)),
                    (packet().0, dest.clone()),
                    std::future::ready(UdpSharing::None),
                    |forwarder, activity| {
                        dials.set(dials.get() + 1);
                        tokio::spawn(async move {
                            tokio::time::sleep(CONNECT).await;
                            activity.fail();
                            drop(forwarder);
                        })
                    },
                )
                .await;
            }
        };
        send(&dests).await;
        tokio::time::sleep(CONNECT + Duration::from_millis(100)).await;
        // Another destination that fails later changes nothing.
        send(&["9.9.9.9:53".parse()?]).await;
        for _ in 0..3 {
            send(&dests).await;
            tokio::time::sleep(UDP_RETRY_INTERVAL / 4).await;
        }
        assert_eq!(dials.get(), 3);
        tokio::time::sleep(UDP_RETRY_INTERVAL).await;
        send(&dests).await;
        assert_eq!(dials.get(), 5);
        Ok(())
    }

    /// Replies the proxy does not attribute (real upstream IP as source) are
    /// mapped back to the fake IP only when the session has a single target.
    #[tokio::test]
    async fn unmatched_reply_falls_back_only_for_single_target() -> anyhow::Result<()>
    {
        async fn reply_src(targets: &[(&str, &str)], real: SocksAddr) -> SocksAddr {
            let (fwd_tx, fwd_rx) = tokio::sync::mpsc::channel(8);
            let (mut reply_tx, reply_rx) = futures::channel::mpsc::channel(8);
            let (local_tx, mut local_rx) = tokio::sync::mpsc::channel(8);
            let sink = futures::sink::drain().sink_map_err(
                |e: std::convert::Infallible| -> std::io::Error { match e {} },
            );
            let sess = Session {
                source: src(),
                ..Default::default()
            };
            let handle = tokio::spawn(relay_udp_session(
                sink,
                reply_rx,
                fwd_rx,
                local_tx,
                sess,
                Activity::new(),
                tracker(),
                false,
                false,
            ));
            for (fake, domain) in targets {
                let fake: SocksAddr = fake.parse().unwrap();
                let dest = if domain.is_empty() {
                    fake.clone()
                } else {
                    SocksAddr::Domain(domain.to_string(), 443)
                };
                fwd_tx
                    .send((UdpPacket::new(b"q".to_vec(), src().into(), fake), dest))
                    .await
                    .unwrap();
            }
            tokio::task::yield_now().await;
            reply_tx
                .send(UdpPacket::new(b"r".to_vec(), real, src().into()))
                .await
                .unwrap();
            let reply = local_rx.recv().await.unwrap();
            handle.abort();
            reply.src_addr
        }

        let real: SocksAddr = "9.9.9.9:443".parse()?;
        let two = [
            ("198.18.0.1:443", "a.example"),
            ("198.18.0.2:443", "b.example"),
        ];
        assert_eq!(
            reply_src(&[("198.18.0.1:443", "a.example")], real.clone()).await,
            "198.18.0.1:443".parse()?
        );
        assert_eq!(reply_src(&two, real.clone()).await, real);
        // A plain target answers from its own address.
        let mixed = [("198.18.0.1:443", "a.example"), ("8.8.8.8:443", "")];
        let plain_target: SocksAddr = "8.8.8.8:443".parse()?;
        assert_eq!(reply_src(&mixed, plain_target.clone()).await, plain_target);
        assert_eq!(
            reply_src(&mixed, real.clone()).await,
            "198.18.0.1:443".parse()?
        );
        // Another port is a third party.
        let third_party: SocksAddr = "9.9.9.9:5000".parse()?;
        for targets in [&mixed[..1], &mixed] {
            assert_eq!(reply_src(targets, third_party.clone()).await, third_party);
        }
        let plain = [("b.example:443", ""), ("198.18.0.1:443", "a.example")];
        let domain: SocksAddr = "b.example:443".parse()?;
        assert_eq!(reply_src(&plain, domain.clone()).await, domain);
        // A domain in another form is mapped back, but not a real address.
        let mixed_case = [("B.Example:443", "b.example")];
        assert_eq!(reply_src(&mixed_case, real.clone()).await, real);
        assert_eq!(
            reply_src(&mixed_case, domain).await,
            "B.Example:443".parse()?
        );
        // Such a domain may also be what answers.
        let other = [mixed[0], ("b.example:443", "")];
        assert_eq!(reply_src(&other, real.clone()).await, real);
        let respelled = [mixed_case[0], ("b.example:443", "")];
        let domain = SocksAddr::Domain("b.example".into(), 443);
        assert_eq!(reply_src(&respelled, domain.clone()).await, domain);
        // Also without a fake IP.
        assert_eq!(
            reply_src(&mixed[1..], SocksAddr::Domain("dns.example".into(), 443))
                .await,
            "8.8.8.8:443".parse()?
        );
        // A domain source can't be delivered to TUN: use the latest target.
        assert_eq!(
            reply_src(&two, SocksAddr::Domain("relay.example".into(), 443)).await,
            "198.18.0.2:443".parse()?
        );
        Ok(())
    }

    #[test]
    fn replies_are_not_guessed_with_a_second_destination() {
        let addr = |last, port| SocketAddr::from(([192, 0, 2, last], port));
        let domain = |name: &str| SocksAddr::Domain(name.to_owned(), 443);
        let fake = SocksAddr::from(addr(1, 443));
        let mut only = OnlyDomain::default();
        only.sent(&domain("a.test"), &fake);
        assert_eq!(only.answered(addr(9, 80)), None);
        for _ in 0..2 {
            assert_eq!(only.answered(addr(9, 443)), Some(&fake));
            assert_eq!(only.answered(addr(8, 443)), None);
            only.sent(&domain("a.test"), &fake);
        }
        // Another name, or another IP of the same name.
        for (name, orig) in [("b.test", 1), ("a.test", 2)] {
            let mut only = OnlyDomain::default();
            only.sent(&domain("a.test"), &fake);
            only.sent(&domain(name), &addr(orig, 443).into());
            assert_eq!(only.answered(addr(9, 443)), None);
            only.sent(&domain("a.test"), &fake);
            assert_eq!(only.answered(addr(9, 443)), None);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn idle_udp_session_expires() {
        let mgr = TimeoutUdpSessionManager::new();
        let handler = outbound("proxy");
        mgr.dispatch(
            udp_key(),
            UdpSessionHandlers::new(std::slice::from_ref(&handler)),
            packet(),
            std::future::ready(UdpSharing::All),
            |forwarder, _| {
                tokio::spawn(async move {
                    let _forwarder = forwarder;
                    std::future::pending::<()>().await
                })
            },
        )
        .await;

        tokio::time::sleep(UDP_SESSION_TIMEOUT + UDP_SESSION_SWEEP * 2).await;
        assert!(mgr.map.read().await.0.is_empty());
    }

    #[tokio::test]
    async fn groups_share_udp_like_the_most_limited_member_used()
    -> anyhow::Result<()> {
        use crate::{
            app::{
                dns::MockClashResolver,
                remote_content_manager::{ProxyHealth, providers},
            },
            proxy::{
                group::{
                    Group, loadbalance, relay, selector, selector::SelectorControl,
                },
                mocks::MockDummyProxyProvider,
                trojan, vmess,
            },
        };

        let direct = outbound("direct");
        let vmess: AnyOutboundHandler =
            Arc::new(vmess::Handler::new(vmess::HandlerOptions {
                name: "vmess".into(),
                common_opts: Default::default(),
                server: "a.test".to_owned(),
                port: 1,
                uuid: String::new(),
                alter_id: 0,
                security: "auto".to_owned(),
                udp: true,
                xudp: false,
                transport: None,
                tls: None,
            }));
        let trojan: AnyOutboundHandler =
            Arc::new(trojan::Handler::new(trojan::HandlerOptions {
                name: "trojan".into(),
                common_opts: Default::default(),
                server: "a.test".to_owned(),
                port: 1,
                password: String::new(),
                udp: true,
                tls: None,
                transport: None,
            }));
        assert_eq!(udp_sharing(&vmess).await, UdpSharing::None);
        assert_eq!(udp_sharing(&direct).await, UdpSharing::All);

        // (members, balanced, relayed)
        for (members, balanced, relayed) in [
            ([&direct, &direct], UdpSharing::All, UdpSharing::All),
            ([&direct, &vmess], UdpSharing::None, UdpSharing::None),
            // DIRECT passes the destination on to the hop before it.
            ([&vmess, &direct], UdpSharing::None, UdpSharing::None),
            ([&vmess, &trojan], UdpSharing::None, UdpSharing::All),
        ] {
            let members: Vec<AnyOutboundHandler> =
                members.into_iter().cloned().collect();
            let mut provider = MockDummyProxyProvider::new();
            provider
                .expect_proxies()
                .returning(move || members.clone().into());
            let provider = Arc::new(provider);
            let balance: AnyOutboundHandler = Arc::new(loadbalance::Handler::new(
                Group {
                    name: "balance".into(),
                    providers: vec![provider.clone()],
                    ..Default::default()
                },
                Default::default(),
                ProxyHealth::for_test(Arc::new(MockClashResolver::new())),
            ));
            let relay = relay::Handler::new(Group {
                providers: vec![provider],
                ..Default::default()
            });
            assert_eq!(udp_sharing(&balance).await, balanced);
            assert_eq!(udp_sharing(&relay).await, relayed);
        }

        // A relay ending in a selector follows the selected member.
        let provider = |members: Vec<AnyOutboundHandler>| {
            let mut provider = MockDummyProxyProvider::new();
            provider
                .expect_proxies()
                .returning(move || members.clone().into());
            Arc::new(provider) as providers::proxy_provider::ArcProxyProvider
        };
        let select = async |name: &str, members, selected: &str| {
            Arc::new(
                selector::Handler::new(
                    Group {
                        name: name.into(),
                        providers: vec![provider(members)],
                        ..Default::default()
                    },
                    false,
                    Some(selected.to_owned()),
                )
                .await,
            )
        };
        let inner =
            select("inner", vec![trojan.clone(), direct.clone()], "trojan").await;
        let members = vec![vmess.clone(), inner.clone() as AnyOutboundHandler];
        let relay = relay::Handler::new(Group {
            providers: vec![provider(members)],
            ..Default::default()
        });
        assert_eq!(udp_sharing(&relay).await, UdpSharing::All);

        // A switch in a nested group or relay hop retires the associations made
        // before it.
        let outer: AnyOutboundHandler =
            select("outer", vec![inner.clone() as _], "inner").await;
        let in_use =
            async |handler| UdpSessionHandlers::new(&handlers_in_use(handler).await);
        let before = [in_use(&outer).await, in_use(&relay).await];
        assert!(before[0].matches(&in_use(&outer).await));
        assert!(before[1].matches(&in_use(&relay).await));
        inner.select("direct").await?;
        assert!(!before[0].matches(&in_use(&outer).await));
        assert!(!before[1].matches(&in_use(&relay).await));
        assert_eq!(udp_sharing(&relay).await, UdpSharing::None);
        Ok(())
    }

    #[tokio::test]
    async fn associations_are_shared_as_far_as_the_outbound_can() {
        let ip = |port| SocksAddr::from((std::net::Ipv4Addr::LOCALHOST, port));
        let domain = |name: &str| SocksAddr::Domain(name.to_owned(), 1);
        for (sharing, expected) in [
            (UdpSharing::All, 1),
            // `b.test` and `c.test` have their own.
            (UdpSharing::OneDomain, 3),
            (UdpSharing::None, 5),
        ] {
            let mgr = TimeoutUdpSessionManager::new();
            let handler = outbound("proxy");
            let destinations = [
                ip(1),
                domain("a.test"),
                domain("b.test"),
                ip(2),
                domain("c.test"),
            ];
            for dst in destinations.iter().chain(&destinations) {
                mgr.dispatch(
                    udp_key(),
                    UdpSessionHandlers::new(std::slice::from_ref(&handler)),
                    (
                        UdpPacket::new(vec![], src().into(), dst.clone()),
                        dst.clone(),
                    ),
                    std::future::ready(sharing),
                    |forwarder, _| {
                        tokio::spawn(async move {
                            let _forwarder = forwarder;
                            std::future::pending::<()>().await
                        })
                    },
                )
                .await;
            }
            assert_eq!(mgr.map.read().await.0.len(), expected, "{sharing:?}");
        }
    }

    /// A new shared association must not take a domain that has its own.
    #[tokio::test]
    async fn a_domain_stays_on_its_own_association() {
        let mgr = TimeoutUdpSessionManager::new();
        let handler = outbound("proxy");
        let send = async |dst: SocksAddr| {
            mgr.dispatch(
                udp_key(),
                UdpSessionHandlers::new(std::slice::from_ref(&handler)),
                (UdpPacket::new(vec![], src().into(), dst.clone()), dst),
                std::future::ready(UdpSharing::OneDomain),
                |forwarder, _| {
                    tokio::spawn(async move {
                        let _forwarder = forwarder;
                        std::future::pending::<()>().await
                    })
                },
            )
            .await;
        };
        let domain = |name: &str| SocksAddr::Domain(name.to_owned(), 1);
        send(domain("a.test")).await;
        send(domain("b.test")).await;
        mgr.map.write().await.0.remove(&udp_key());
        send(packet().1).await;
        send(domain("b.test")).await;
        let shared = async || {
            let map = mgr.map.read().await;
            map.0.get(&udp_key()).map(|val| val.domain.clone())
        };
        assert_eq!(shared().await, Some(None));
        send(domain("c.test")).await;
        assert_eq!(shared().await, Some(Some(domain("c.test"))));
        assert_eq!(mgr.map.read().await.0.len(), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn a_client_is_limited_to_a_number_of_single_destination_associations() {
        let mut map = OutboundHandleMap::new();
        let handler = outbound("proxy");
        let key = |port| OutboundHandleKey {
            destination: Some((std::net::Ipv4Addr::LOCALHOST, port).into()),
            ..udp_key()
        };
        let mut receivers = vec![];
        for port in 0..UDP_SESSION_MAX_DESTINATIONS as u16 + 1 {
            tokio::time::advance(Duration::from_millis(1)).await;
            let (tx, rx) = tokio::sync::mpsc::channel(1);
            receivers.push(rx);
            map.make_room(&key(port));
            map.0.insert(
                key(port),
                association(
                    UdpSessionHandlers::new(std::slice::from_ref(&handler)),
                    tokio::spawn(async {}),
                    tx,
                ),
            );
        }
        assert_eq!(map.0.len(), UDP_SESSION_MAX_DESTINATIONS);
        assert!(!map.0.contains_key(&key(0)), "the longest idle one ends");
        assert!(map.0.contains_key(&key(1)));
    }

    /// A connect that hangs must not hold up packets for other flows, and
    /// packets for the hanging flow are queued (then dropped), not waited on.
    #[tokio::test]
    async fn pending_udp_connect_does_not_block_other_flows() {
        let mgr = TimeoutUdpSessionManager::new();
        let handler = outbound("proxy");
        let route = || UdpSessionHandlers::new(std::slice::from_ref(&handler));
        let slow_key = || OutboundHandleKey {
            outbound_name: "slow".to_owned(),
            src_addr: src(),
            destination: None,
            iface: None,
        };

        for _ in 0..UDP_SESSION_QUEUE * 2 {
            tokio::time::timeout(
                Duration::from_secs(1),
                mgr.dispatch(
                    slow_key(),
                    route(),
                    packet(),
                    std::future::ready(UdpSharing::All),
                    |forwarder, _| {
                        tokio::spawn(async move {
                            let _forwarder = forwarder;
                            std::future::pending::<()>().await
                        })
                    },
                ),
            )
            .await
            .expect("dispatch waited on a pending connect");
        }

        let (got_tx, mut got_rx) = tokio::sync::mpsc::channel(1);
        mgr.dispatch(
            udp_key(),
            route(),
            packet(),
            std::future::ready(UdpSharing::All),
            |mut forwarder, _| {
                tokio::spawn(async move {
                    if let Some(p) = forwarder.recv().await {
                        let _ = got_tx.send(p).await;
                    }
                })
            },
        )
        .await;
        tokio::time::timeout(Duration::from_secs(1), got_rx.recv())
            .await
            .expect("other flow stalled behind the pending connect")
            .expect("packet delivered");
    }

    /// A dispatcher with DIRECT as its only outbound and `dns` as nameserver.
    async fn direct_dispatcher(
        dns: SocketAddr,
        enhance_mode: DNSMode,
        rules: Vec<crate::config::rule::RuleType>,
        mode: RunMode,
    ) -> anyhow::Result<Dispatcher> {
        use crate::{
            app::{
                dns::{
                    Config, EnhancedResolver,
                    config::{DNSNetMode, NameServer},
                },
                outbound::manager::{OutboundManager, OutboundManagerOptions},
                profile::ThreadSafeCacheFile,
                remote_content_manager::ProxyHealth,
                router::Router,
            },
            proxy::direct,
        };

        let nameserver = NameServer {
            net: DNSNetMode::Udp,
            host: url::Host::Ipv4(std::net::Ipv4Addr::LOCALHOST),
            port: dns.port(),
            path: None,
            interface: None,
            proxy: None,
        };
        let resolver: ThreadSafeDNSResolver = Arc::new(
            EnhancedResolver::new(
                Config {
                    nameserver: vec![nameserver],
                    enhance_mode,
                    fake_ip_range: "198.18.0.1/16".parse()?,
                    ..Default::default()
                },
                ThreadSafeCacheFile::new("", false),
                None,
                &Default::default(),
                None,
                None,
                None,
            )
            .await,
        );
        let outbounds = OutboundManager::new(OutboundManagerOptions {
            plain_outbounds: vec![Arc::new(direct::Handler::new(PROXY_DIRECT))],
            groups: vec![],
            proxy_providers: HashMap::new(),
            proxy_names: vec![],
            dns_resolver: resolver.clone(),
            cache_store: ThreadSafeCacheFile::new("", false),
            cwd: ".".to_owned(),
            proxy_health: ProxyHealth::for_test(resolver.clone()),
            outbound_registry: Default::default(),
            plugins: Default::default(),
        })
        .await?;
        let router = Router::new(
            rules,
            HashMap::new(),
            resolver.clone(),
            None,
            None,
            None,
            ".".to_owned(),
        )?;
        Ok(Dispatcher::new(DispatcherOptions {
            outbound_manager: Arc::new(outbounds),
            router: Arc::new(router),
            resolver,
            mode,
            statistics_manager: Manager::new(),
            tcp_buffer_size: None,
            default_interface: Default::default(),
        }))
    }

    /// The reply to an A query: 127.0.0.1.
    fn dns_reply(query: &[u8]) -> Vec<u8> {
        // The question ends 4 bytes after the root label.
        let name = query[12..].iter().position(|b| *b == 0).unwrap_or(0);
        let mut reply = query[..12 + name + 5].to_vec();
        reply[2..12].copy_from_slice(&[0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]);
        reply.extend([0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 127, 0, 0, 1]);
        reply
    }

    /// One client socket whose packets all go to DIRECT. Every name is at
    /// 127.0.0.1, except slow.test, which gets no answer.
    struct DirectClient {
        resolver: ThreadSafeDNSResolver,
        packets: tokio::sync::mpsc::Sender<UdpPacket>,
        replies: tokio::sync::mpsc::Receiver<UdpPacket>,
        /// Gets an item once slow.test is looked up.
        slow_lookups: tokio::sync::mpsc::Receiver<()>,
    }

    impl DirectClient {
        async fn new(enhance_mode: DNSMode) -> anyhow::Result<Self> {
            let dns = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
            let dispatcher = direct_dispatcher(
                dns.local_addr()?,
                enhance_mode,
                vec![],
                RunMode::Direct,
            )
            .await?;
            let (looked_up, slow_lookups) = tokio::sync::mpsc::channel(1);
            tokio::spawn(async move {
                let mut buf = [0; 512];
                while let Ok((n, from)) = dns.recv_from(&mut buf).await {
                    if buf[..n].windows(4).any(|label| label == b"slow") {
                        let _ = looked_up.try_send(());
                    } else {
                        let _ = dns.send_to(&dns_reply(&buf[..n]), from).await;
                    }
                }
            });
            let (inbound, replies) = tokio::sync::mpsc::channel(8);
            let (packets, outbound) = tokio::sync::mpsc::channel(8);
            // The session goes on without its close sender.
            let _close = dispatcher
                .dispatch_datagram(
                    Session {
                        network: Network::Udp,
                        ..Default::default()
                    },
                    Box::new(crate::proxy::datagram::ChannelDatagram::new(
                        inbound, outbound,
                    )),
                )
                .await;
            Ok(Self {
                resolver: dispatcher.resolver.clone(),
                packets,
                replies,
                slow_lookups,
            })
        }

        /// Where the client sends packets for `name`: to its fake IP, if they
        /// are on.
        async fn address(&self, name: &str, port: u16) -> anyhow::Result<SocksAddr> {
            if !self.resolver.fake_ip_enabled() {
                return Ok(SocksAddr::Domain(name.to_owned(), port));
            }
            let ips = self.resolver.resolve_v4(name, true).await?;
            let ip = ips.first().context("no fake IP")?;
            assert_eq!(ip.octets()[..2], [198, 18]);
            Ok((*ip, port).into())
        }

        async fn send(&self, data: &[u8], dst: &SocksAddr) -> anyhow::Result<()> {
            let packet = UdpPacket::new(data.to_vec(), src().into(), dst.clone());
            self.packets.send(packet).await?;
            Ok(())
        }

        /// Sends `data` to `dst` and returns the source that `server` sees.
        async fn source_seen(
            &self,
            server: &tokio::net::UdpSocket,
            data: &[u8],
            dst: &SocksAddr,
        ) -> anyhow::Result<SocketAddr> {
            self.send(data, dst).await?;
            let mut buf = [0; 64];
            let received = server.recv_from(&mut buf);
            let (n, from) =
                tokio::time::timeout(Duration::from_secs(2), received).await??;
            assert_eq!(&buf[..n], data);
            Ok(from)
        }

        /// Sends a packet from `server` to `mapped` and returns the source that
        /// the client sees.
        async fn reply_source(
            &mut self,
            server: &tokio::net::UdpSocket,
            mapped: SocketAddr,
        ) -> anyhow::Result<SocksAddr> {
            server.send_to(b"r", mapped).await?;
            let reply =
                tokio::time::timeout(Duration::from_secs(2), self.replies.recv())
                    .await?
                    .context("the session ended")?;
            Ok(reply.src_addr)
        }
    }

    #[tokio::test]
    async fn a_direct_lookup_does_not_block_other_names() -> anyhow::Result<()> {
        for mode in [DNSMode::Normal, DNSMode::FakeIp] {
            let mut client = DirectClient::new(mode).await?;
            let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
            let port = server.local_addr()?.port();
            let live = client.address("live.test", port).await?;
            let slow = client.address("slow.test", port).await?;
            let mapped = client.source_seen(&server, b"q", &live).await?;

            client.send(b"q", &slow).await?;
            let lookup = tokio::time::timeout(
                Duration::from_secs(2),
                client.slow_lookups.recv(),
            );
            assert!(lookup.await?.is_some());

            // The lookup is never answered. Both directions go on.
            assert_eq!(client.reply_source(&server, mapped).await?, live);
            assert_eq!(client.source_seen(&server, b"q", &live).await?, mapped);
        }
        Ok(())
    }

    /// Full cone NAT (RFC 4787): one source port for every destination, by name
    /// or IP, and anyone can reach the client there.
    #[tokio::test]
    async fn direct_is_a_full_cone_nat() -> anyhow::Result<()> {
        for mode in [DNSMode::Normal, DNSMode::FakeIp] {
            let mut client = DirectClient::new(mode).await?;
            let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
            let other = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
            let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
            let stranger = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
            let peer_address = SocksAddr::from(peer.local_addr()?);
            let stranger_address = SocksAddr::from(stranger.local_addr()?);

            let port = server.local_addr()?.port();
            let name = client.address("a.test", port).await?;
            let mapped = client.source_seen(&server, b"q", &name).await?;
            // A stranger is not taken for the only destination so far.
            let source = client.reply_source(&stranger, mapped).await?;
            assert_eq!(source, stranger_address);

            let port = other.local_addr()?.port();
            let second = client.address("b.test", port).await?;
            assert_eq!(client.source_seen(&other, b"q", &second).await?, mapped);
            let seen = client.source_seen(&peer, b"q", &peer_address).await?;
            assert_eq!(seen, mapped);

            for (socket, source) in [
                (&server, name),
                (&other, second),
                (&peer, peer_address),
                (&stranger, stranger_address),
            ] {
                assert_eq!(client.reply_source(socket, mapped).await?, source);
            }
        }
        Ok(())
    }

    /// The servers see one source port, except where two names share a server.
    #[tokio::test]
    async fn names_on_one_server_keep_their_replies() -> anyhow::Result<()> {
        for mode in [DNSMode::Normal, DNSMode::FakeIp] {
            let mut client = DirectClient::new(mode).await?;
            let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
            let other = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
            let port = server.local_addr()?.port();
            let a = client.address("a.test", port).await?;
            let b = client.address("b.test", port).await?;
            let first = client.source_seen(&server, b"q", &a).await?;
            let second = client.source_seen(&server, b"q", &b).await?;
            assert_ne!(first, second);
            for _ in 0..2 {
                for (mapped, name) in [(first, &a), (second, &b)] {
                    assert_eq!(
                        client.source_seen(&server, b"q", name).await?,
                        mapped
                    );
                    assert_eq!(client.reply_source(&server, mapped).await?, *name);
                }
            }
            // Strangers reach the client on either port.
            let stranger = SocksAddr::from(other.local_addr()?);
            for mapped in [first, second] {
                assert_eq!(client.reply_source(&other, mapped).await?, stranger);
            }
            // Another server is not affected, whatever the name.
            let b = client.address("b.test", other.local_addr()?.port()).await?;
            assert_eq!(client.source_seen(&other, b"q", &b).await?, first);
        }
        Ok(())
    }

    /// STUN asks for the source port, so it can't get one of its own.
    #[tokio::test]
    async fn stun_names_on_one_server_share_the_port() -> anyhow::Result<()> {
        let request =
            |id: u8| [&b"\x00\x01\x00\x00\x21\x12\xa4\x42"[..], &[id; 12]].concat();
        for mode in [DNSMode::Normal, DNSMode::FakeIp] {
            let mut client = DirectClient::new(mode).await?;
            let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
            let port = server.local_addr()?.port();
            let a = client.address("a.test", port).await?;
            let b = client.address("b.test", port).await?;
            let mapped = client.source_seen(&server, &request(1), &a).await?;
            let seen = client.source_seen(&server, &request(2), &b).await?;
            assert_eq!(seen, mapped);
            for (id, name) in [(1, &a), (2, &b), (1, &a)] {
                server.send_to(&request(id), mapped).await?;
                let reply = tokio::time::timeout(
                    Duration::from_secs(2),
                    client.replies.recv(),
                )
                .await?
                .context("the session ended")?;
                assert_eq!(reply.src_addr, *name);
            }
            // It is no reason for other packets to take over the server: the
            // flow of the first name keeps its port and replies.
            assert_eq!(client.source_seen(&server, b"q", &a).await?, mapped);
            let own = client.source_seen(&server, b"q", &b).await?;
            assert_ne!(own, mapped);
            for (mapped, name) in [(mapped, &a), (own, &b)] {
                assert_eq!(client.source_seen(&server, b"q", name).await?, mapped);
                assert_eq!(client.reply_source(&server, mapped).await?, *name);
            }
        }
        Ok(())
    }

    /// Without fake IPs, the client's DNS queries give an IP a name for a
    /// while, and then maybe another one. Its flow must not notice.
    #[tokio::test]
    async fn names_found_for_an_ip_keep_its_port() -> anyhow::Result<()> {
        use hickory_proto::{op, rr};

        let mut client = DirectClient::new(DNSMode::Normal).await?;
        let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
        let address = server.local_addr()?;
        let dst = SocksAddr::from(address);
        let mapped = client.source_seen(&server, b"q", &dst).await?;
        for name in ["a.test", "b.test"] {
            let mut query = op::Message::query();
            query.add_query(op::Query::query(
                rr::Name::from_ascii(format!("{name}."))?,
                rr::RecordType::A,
            ));
            client.resolver.exchange(&query).await?;
            let found = client.resolver.cached_for(address.ip()).await;
            assert_eq!(found.as_deref(), Some(name));
            assert_eq!(client.source_seen(&server, b"q", &dst).await?, mapped);
            assert_eq!(client.reply_source(&server, mapped).await?, dst);
        }
        Ok(())
    }

    /// Rules that wait for DNS hold up the packets of their own flow only.
    #[tokio::test]
    async fn a_slow_dns_lookup_does_not_block_other_flows() -> anyhow::Result<()> {
        use crate::{config::rule::RuleType, proxy::datagram::ChannelDatagram};
        use tokio::net::UdpSocket;

        let dns = UdpSocket::bind("127.0.0.1:0").await?;
        let rule = RuleType::new("IP-CIDR", "127.0.0.0/8", PROXY_DIRECT, None)?;
        let dispatcher = direct_dispatcher(
            dns.local_addr()?,
            DNSMode::Normal,
            vec![rule],
            RunMode::Rule,
        )
        .await?;

        let (replies, _inbound) = tokio::sync::mpsc::channel(8);
        let (client, packets) = tokio::sync::mpsc::channel(8);
        let _close = dispatcher
            .dispatch_datagram(
                Session {
                    network: crate::session::Network::Udp,
                    ..Default::default()
                },
                Box::new(ChannelDatagram::new(replies, packets)),
            )
            .await;

        let target = UdpSocket::bind("127.0.0.1:0").await?;
        let address = target.local_addr()?;
        let slow = SocksAddr::Domain("slow.test".into(), address.port());
        // As many as may wait, and never answered
        let stuck = (1..=ROUTING_MAX as u16)
            .map(|port| ("stuck", SocksAddr::Domain("never.test".into(), port)));
        let packets = [("slow 1", slow.clone()), ("slow 2", slow)]
            .into_iter()
            .chain(stuck)
            .chain([("other", address.into())]);
        for (data, dst) in packets {
            client.send(UdpPacket::new(data, src().into(), dst)).await?;
        }
        let received = async || {
            let mut buf = [0; 64];
            let n =
                tokio::time::timeout(Duration::from_secs(3), target.recv(&mut buf))
                    .await??;
            anyhow::Ok(String::from_utf8_lossy(&buf[..n]).into_owned())
        };
        assert_eq!(received().await?, "other");

        tokio::spawn(async move {
            let mut buf = [0; 512];
            while let Ok((n, from)) = dns.recv_from(&mut buf).await {
                if !buf[..n].windows(4).any(|label| label == b"slow") {
                    continue;
                }
                let _ = dns.send_to(&dns_reply(&buf[..n]), from).await;
            }
        });
        assert_eq!(received().await?, "slow 1");
        assert_eq!(received().await?, "slow 2");
        Ok(())
    }

    #[tokio::test]
    async fn diagnostics_route_respects_modes_and_explicit_proxy()
    -> anyhow::Result<()> {
        use crate::app::{dns::MockClashResolver, router::Router};

        let router = Arc::new(Router::new(
            vec!["MATCH,rule-outbound".parse()?],
            HashMap::new(),
            Arc::new(MockClashResolver::new()),
            None,
            None,
            None,
            String::new(),
        )?);
        let default_interface = SharedOutboundInterface::default();
        let cases = [
            (RunMode::Rule, None, "rule-outbound", true),
            (RunMode::Direct, None, "DIRECT", false),
            (RunMode::Global, None, "GLOBAL", false),
            (RunMode::Rule, Some("fixed-proxy"), "fixed-proxy", false),
        ];

        for (mode, proxy, expected_target, expected_rule) in cases {
            let mut session = Session::default();
            let (target, rule) = route_session(
                &mut session,
                mode,
                &router,
                &default_interface,
                proxy,
            )
            .await;
            assert_eq!(target, expected_target);
            assert_eq!(rule.is_some(), expected_rule);
        }
        Ok(())
    }

    #[tokio::test]
    async fn tun_keeps_its_binding_when_the_dispatcher_default_changes()
    -> anyhow::Result<()> {
        use crate::{
            app::{
                dns::MockClashResolver,
                net::{InterfaceInfo, OutboundInterface},
                router::Router,
            },
            session::Type,
        };

        let iface = |index: u32| {
            Some(OutboundInterface::Explicit(InterfaceInfo {
                name: index.to_string(),
                addr_v4: None,
                netmask_v4: None,
                broadcast_v4: None,
                addr_v6: None,
                netmask_v6: None,
                broadcast_v6: None,
                index,
                mac_addr: None,
            }))
        };
        let resolver: ThreadSafeDNSResolver = Arc::new(MockClashResolver::new());
        let router: ArcRouter = Arc::new(Router::new(
            vec![],
            HashMap::new(),
            resolver,
            None,
            None,
            None,
            ".".to_owned(),
        )?);
        let default = SharedOutboundInterface::default();
        let route = async |typ, iface| {
            let mut sess = Session {
                typ,
                iface,
                ..Default::default()
            };
            route_session(&mut sess, RunMode::Direct, &router, &default, None).await;
            sess.iface.map(|iface| iface.index)
        };
        assert_eq!(route(Type::Http, None).await, None);
        *default.write().await = iface(1);
        assert_eq!(route(Type::Http, None).await, Some(1));
        assert_eq!(route(Type::Http, iface(2)).await, Some(2));
        // During reload the shared default may still belong to the old runtime.
        assert_eq!(route(Type::Tun, None).await, None);
        assert_eq!(route(Type::Tun, iface(2)).await, Some(2));
        Ok(())
    }

    #[tokio::test]
    async fn udp_flows_on_different_interfaces_get_separate_sockets()
    -> anyhow::Result<()> {
        use crate::{
            app::{
                outbound::manager::{OutboundManager, OutboundManagerOptions},
                profile::ThreadSafeCacheFile,
                remote_content_manager::ProxyHealth,
                router::Router,
            },
            config::rule::RuleType,
            proxy::{datagram::ChannelDatagram, direct},
        };
        use tokio::net::UdpSocket;

        use crate::app::dns::{Config, EnhancedResolver};
        use network_interface::{NetworkInterface, NetworkInterfaceConfig};

        // The loopback interface is named differently across platforms
        // (lo, lo0, ...), so find it by its loopback address.
        let loopback = NetworkInterface::show()?
            .into_iter()
            .find(|iface| iface.addr.iter().any(|addr| addr.ip().is_loopback()))
            .map(|iface| iface.name)
            .ok_or_else(|| anyhow::anyhow!("no loopback interface found"))?;
        assert!(
            crate::app::net::get_interface_by_name(&loopback).is_some(),
            "loopback interface {loopback} was not found by name"
        );
        let loopback_param = format!("interface={loopback}");
        let resolver: ThreadSafeDNSResolver = Arc::new(
            EnhancedResolver::new(
                Config::default(),
                ThreadSafeCacheFile::new("", false),
                None,
                &Default::default(),
                None,
                None,
                None,
            )
            .await,
        );
        let outbounds = OutboundManager::new(OutboundManagerOptions {
            plain_outbounds: vec![Arc::new(direct::Handler::new(PROXY_DIRECT))],
            groups: vec![],
            proxy_providers: HashMap::new(),
            proxy_names: vec![],
            dns_resolver: resolver.clone(),
            cache_store: ThreadSafeCacheFile::new("", false),
            cwd: ".".to_owned(),
            proxy_health: ProxyHealth::for_test(resolver.clone()),
            outbound_registry: Default::default(),
            plugins: Default::default(),
        })
        .await?;
        let a = UdpSocket::bind("127.0.0.1:0").await?;
        let b = UdpSocket::bind("127.0.0.1:0").await?;
        let port_a = a.local_addr()?.port().to_string();
        let port_b = b.local_addr()?.port().to_string();
        let router = Router::new(
            vec![
                RuleType::new(
                    "DST-PORT",
                    &port_a,
                    PROXY_DIRECT,
                    Some(vec![loopback_param.as_str()]),
                )?,
                RuleType::new(
                    "DST-PORT",
                    &port_b,
                    PROXY_DIRECT,
                    Some(vec!["interface=no-such-if0"]),
                )?,
            ],
            HashMap::new(),
            resolver.clone(),
            None,
            None,
            None,
            ".".to_owned(),
        )?;
        let dispatcher = Dispatcher::new(DispatcherOptions {
            outbound_manager: Arc::new(outbounds),
            router: Arc::new(router),
            resolver,
            mode: RunMode::Rule,
            statistics_manager: Manager::new(),
            tcp_buffer_size: None,
            default_interface: Default::default(),
        });
        let (replies, _inbound) = tokio::sync::mpsc::channel(8);
        let (client, packets) = tokio::sync::mpsc::channel(8);
        let _close = dispatcher
            .dispatch_datagram(
                Session {
                    network: crate::session::Network::Udp,
                    ..Default::default()
                },
                Box::new(ChannelDatagram::new(replies, packets)),
            )
            .await;

        // Both flows come from one client socket and use the same outbound,
        // but their rules select different interfaces (the second one is
        // unknown, so it falls back to the default interface). Each needs its
        // own outbound socket, which the destinations see as different source
        // ports.
        let mut buf = [0; 64];
        client
            .send(UdpPacket::new(
                b"to a".to_vec(),
                src().into(),
                a.local_addr()?.into(),
            ))
            .await?;
        let (_, from_a) =
            tokio::time::timeout(Duration::from_secs(3), a.recv_from(&mut buf))
                .await??;
        client
            .send(UdpPacket::new(
                b"to b".to_vec(),
                src().into(),
                b.local_addr()?.into(),
            ))
            .await?;
        let (_, from_b) =
            tokio::time::timeout(Duration::from_secs(3), b.recv_from(&mut buf))
                .await??;
        assert_ne!(
            from_a.port(),
            from_b.port(),
            "flows routed through different interfaces shared an outbound socket"
        );
        Ok(())
    }

    fn cached_route(mode: RunMode) -> CachedRoute {
        CachedRoute {
            mode,
            outbound_name: "proxy".to_owned(),
            dest: packet().1,
            sess: Session::default(),
            rule: None,
            created: Instant::now(),
        }
    }

    fn route_key(port: u16) -> RouteKey {
        RouteKey {
            src_addr: src(),
            dst_addr: SocketAddr::new([1, 1, 1, 1].into(), port).into(),
            inbound_user: None,
        }
    }

    #[tokio::test(start_paused = true)]
    async fn route_cache_expires_on_ttl_mode_or_destination_change() {
        let dest = packet().1;
        let other: SocksAddr = SocketAddr::new([2, 2, 2, 2].into(), 53).into();
        let mut cache = RouteCache::default();
        cache.insert(route_key(53), cached_route(RunMode::Rule));
        assert!(cache.get(&route_key(53), RunMode::Rule, &dest).is_some());
        assert!(cache.get(&route_key(53), RunMode::Global, &dest).is_none());
        assert!(cache.get(&route_key(54), RunMode::Rule, &dest).is_none());
        // A fake IP now owned by another domain must be routed again.
        assert!(cache.get(&route_key(53), RunMode::Rule, &other).is_none());

        // Use does not extend the entry.
        tokio::time::advance(ROUTE_CACHE_TTL / 2).await;
        assert!(cache.get(&route_key(53), RunMode::Rule, &dest).is_some());
        tokio::time::advance(ROUTE_CACHE_TTL / 2).await;
        assert!(cache.get(&route_key(53), RunMode::Rule, &dest).is_none());

        for port in 0..(ROUTE_CACHE_MAX as u16 + 10) {
            cache.insert(route_key(port), cached_route(RunMode::Rule));
        }
        assert!(cache.0.len() <= ROUTE_CACHE_MAX);
    }

    #[tokio::test]
    async fn reverse_lookup_drops_stale_fake_ip_instead_of_routing_as_real_ip() {
        use crate::app::dns::MockClashResolver;

        let active_fake: std::net::IpAddr = "198.18.0.10".parse().unwrap();
        let stale_fake: std::net::IpAddr = "198.18.0.11".parse().unwrap();
        let real_ip: std::net::IpAddr = "1.1.1.1".parse().unwrap();

        let mut mock = MockClashResolver::new();
        mock.expect_fake_ip_enabled().return_const(true);
        mock.expect_is_fake_ip_range()
            .returning(move |ip| ip == active_fake || ip == stale_fake);
        mock.expect_reverse_lookup().returning(move |ip| {
            (ip == active_fake).then(|| "example.com".to_owned())
        });

        let resolver: Arc<dyn ClashResolver> = Arc::new(mock);

        // Active fake IP resolves back to its domain.
        let resolved =
            reverse_lookup(&resolver, &SocketAddr::new(active_fake, 443).into())
                .await;
        assert_eq!(
            resolved,
            Some(SocksAddr::try_from(("example.com".to_owned(), 443)).unwrap())
        );

        // Evicted/flushed fake IP inside the lease range must be dropped
        // (None), not returned as a literal destination IP.
        let stale =
            reverse_lookup(&resolver, &SocketAddr::new(stale_fake, 443).into())
                .await;
        assert_eq!(stale, None);

        // Real IP outside the fake-IP pool passes through unchanged.
        let direct =
            reverse_lookup(&resolver, &SocketAddr::new(real_ip, 443).into()).await;
        assert_eq!(direct, Some(SocketAddr::new(real_ip, 443).into()));
    }

    #[tokio::test]
    async fn destination_names_have_one_form() {
        let mut mock = crate::app::dns::MockClashResolver::new();
        mock.expect_fake_ip_enabled().return_const(false);
        mock.expect_cached_for()
            .returning(|_| Some("B\u{fc}cher.test".to_owned()));
        let resolver: ThreadSafeDNSResolver = Arc::new(mock);
        let name = |name: &str| SocksAddr::Domain(name.to_owned(), 443);
        for (dst, expected) in [
            (name("Example.test."), name("example.test")),
            (name("b\u{fc}cher.test"), name("xn--bcher-kva.test")),
            (
                SocketAddr::from(([192, 0, 2, 1], 443)).into(),
                name("xn--bcher-kva.test"),
            ),
            (name("\u{0}"), name("\u{0}")),
        ] {
            assert_eq!(reverse_lookup(&resolver, &dst).await, Some(expected));
        }
    }
}
