use std::{
    collections::HashMap,
    net::{IpAddr, Ipv6Addr, SocketAddr},
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::Duration,
};

use bytes::Bytes;
use futures::{SinkExt, StreamExt};
use hickory_proto::{
    op::{Message, Query},
    rr::{Name, RData, Record, RecordType},
};
use rand::seq::IndexedRandom;
use tokio::{sync::mpsc::Sender, time::Instant};
use tracing::{debug, trace, warn};

use super::{Socket, new_udp_socket};
use crate::{
    app::dns::ThreadSafeDNSResolver,
    proxy::datagram::{ChannelDatagram, UdpPacket},
    session::SocksAddr,
};

/// Resolves UDP destinations outside the poll loop: a lookup over the tunnel
/// needs that loop to run.
#[derive(Clone)]
pub(super) struct UdpDns {
    pub(super) addr_v6: Option<Ipv6Addr>,
    pub(super) dns_servers: Vec<SocketAddr>,
    pub(super) socket_notifier: Sender<Socket>,
    pub(super) cache: Arc<Mutex<DnsCache>>,
}

/// Addresses by host, and until when they are valid.
pub(super) type DnsCache = HashMap<String, (IpAddr, Instant)>;

/// An address, and for how many seconds it is valid.
type Answer = Option<(IpAddr, u32)>;

const MAX_CACHED: usize = 1024;
const MAX_TTL: Duration = Duration::from_secs(3600);
const QUERY_TIMEOUT: Duration = Duration::from_secs(5);
const RESEND_AFTER: Duration = Duration::from_secs(1);
/// How long an IPv4 answer waits for the IPv6 one.
const V6_DELAY: Duration = Duration::from_millis(50);

impl UdpDns {
    pub(super) async fn resolve(
        &self,
        domain: &str,
        resolver: Option<&ThreadSafeDNSResolver>,
    ) -> Option<IpAddr> {
        if let Ok(ip) = domain.parse::<IpAddr>() {
            return Some(ip);
        }
        let dns_server = self.dns_servers.choose(&mut rand::rng());
        if let Some(dns_server) = dns_server {
            let ip = self.look_up_dns(domain, *dns_server).await;
            if let Some(ip) = ip {
                debug!("host {} resolved to {} on wg stack", domain, ip);
            }
            ip
        } else {
            match resolver?.resolve(domain, false).await {
                Ok(Some(ip)) => {
                    debug!("host {} resolved to {} on local", domain, ip);
                    Some(ip)
                }
                _ => None,
            }
        }
    }

    pub(super) async fn look_up_dns(
        &self,
        host: &str,
        server: SocketAddr,
    ) -> Option<IpAddr> {
        let now = Instant::now();
        if let Some((ip, until)) = self.cache().get(host)
            && *until > now
        {
            return Some(*ip);
        }
        debug!("looking up {} on {}", host, server);
        let v4 = self.query(RecordType::A, host, server);
        let (ip, ttl) = if self.addr_v6.is_some() {
            let v6 = self.query(RecordType::AAAA, host, server);
            prefer_v6(v4, v6).await?
        } else {
            v4.await?
        };
        let mut cache = self.cache();
        if cache.len() >= MAX_CACHED {
            cache.retain(|_, (_, until)| *until > now);
        }
        if cache.len() < MAX_CACHED {
            let ttl = Duration::from_secs(ttl.into());
            cache.insert(host.to_owned(), (ip, Instant::now() + ttl.min(MAX_TTL)));
        }
        Some(ip)
    }

    fn cache(&self) -> MutexGuard<'_, DnsCache> {
        self.cache.lock().unwrap_or_else(PoisonError::into_inner)
    }

    async fn query(
        &self,
        rtype: RecordType,
        host: &str,
        server: SocketAddr,
    ) -> Answer {
        // An invalid name must fail the lookup, not abort the process.
        let mut name = Name::from_str_relaxed(host)
            .ok()?
            .append_domain(&Name::root())
            .ok()?;
        let mut socket = new_udp_socket(&self.socket_notifier, None).await;
        let deadline = Instant::now() + QUERY_TIMEOUT;
        let mut ttl = u32::MAX;
        loop {
            let answers =
                exchange(rtype, &name, server, &mut socket, deadline).await?;
            // The records of a chain may come in any order.
            for _ in 0..=answers.len() {
                let Some(answer) = answers.iter().find(|a| {
                    a.name == name
                        && [rtype, RecordType::CNAME].contains(&a.record_type())
                }) else {
                    break;
                };
                ttl = ttl.min(answer.ttl);
                match &answer.data {
                    RData::A(addr) => return Some((addr.0.into(), ttl)),
                    RData::AAAA(addr) => return Some((addr.0.into(), ttl)),
                    RData::CNAME(target) => name = target.0.clone(),
                    _ => return None,
                }
            }
            // The server only named the target: ask for that, if there is one.
            answers.iter().find(
                |a| matches!(&a.data, RData::CNAME(target) if target.0 == name),
            )?;
        }
    }
}

/// IPv6 wins, but a late or lost answer must not hold up the IPv4 one.
async fn prefer_v6(
    v4: impl Future<Output = Answer>,
    v6: impl Future<Output = Answer>,
) -> Answer {
    tokio::pin!(v4, v6);
    tokio::select! {
        v6 = &mut v6 => match v6 {
            Some(v6) => Some(v6),
            None => v4.await,
        },
        v4 = &mut v4 => match v4 {
            Some(v4) => tokio::time::timeout(V6_DELAY, v6)
                .await
                .ok()
                .flatten()
                .or(Some(v4)),
            None => v6.await,
        },
    }
}

/// Asks until `server` answers, as the query or its answer may get lost.
async fn exchange(
    rtype: RecordType,
    name: &Name,
    server: SocketAddr,
    socket: &mut ChannelDatagram,
    deadline: Instant,
) -> Option<Vec<Record>> {
    let mut query = Message::query();
    query.add_query(Query::query(name.clone(), rtype));
    query.metadata.recursion_desired = true;
    query.metadata.id = rand::random();
    let data = Bytes::from(query.to_vec().ok()?);

    while Instant::now() < deadline {
        let packet =
            UdpPacket::new(data.clone(), SocksAddr::any_ipv4(), server.into());
        socket.send(packet).await.ok()?;
        trace!("sent dns query: {:?}", query);

        let resend = deadline.min(Instant::now() + RESEND_AFTER);
        while let Ok(packet) = tokio::time::timeout_at(resend, socket.next()).await {
            let packet = packet?;
            // Only the queried server's answer to this query counts.
            if packet.src_addr == SocksAddr::Ip(server)
                && let Ok(answer) = Message::from_vec(&packet.data)
                && answer.metadata.id == query.metadata.id
            {
                trace!("got dns response: {:?}", answer);
                return Some(answer.answers);
            }
        }
    }
    warn!("wg dns query timed out with server {server}");
    None
}
