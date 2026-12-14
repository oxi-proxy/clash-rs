use std::{
    io,
    net::{IpAddr, SocketAddr, SocketAddrV6},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use tokio::net::{TcpListener, TcpStream};
use tracing::warn;

use super::{ToCanonical, apply_tcp_options, try_create_dualstack_tcplistener};

/// Accepts the TCP connections an inbound may serve.
pub struct TcpAcceptor {
    listener: TcpListener,
    sources: Arc<SourceFilter>,
    inbound: &'static str,
}

impl TcpAcceptor {
    pub fn new(
        listener: TcpListener,
        sources: Arc<SourceFilter>,
        inbound: &'static str,
    ) -> Self {
        Self {
            listener,
            sources,
            inbound,
        }
    }

    pub fn bind(
        addr: SocketAddr,
        allow_lan: impl Into<AllowLan>,
        inbound: &'static str,
    ) -> io::Result<Self> {
        Ok(Self::new(
            try_create_dualstack_tcplistener(addr)?,
            Arc::new(SourceFilter::new(allow_lan)),
            inbound,
        ))
    }

    /// The next allowed connection and its canonical source. Cancel safe.
    pub async fn accept(&self) -> (TcpStream, SocketAddr) {
        let inbound = self.inbound;
        loop {
            let (socket, src) = match self.listener.accept().await {
                Ok((socket, src)) => (socket, src.to_canonical()),
                Err(e) => {
                    warn!("{inbound} accept failed: {e}");
                    // A persistent error such as EMFILE must not spin.
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            };
            if !self.sources.allows(src) {
                warn!("{inbound} connection from {src} rejected: allow-lan is off");
                continue;
            }
            if let Err(e) = apply_tcp_options(&socket) {
                warn!("{inbound} apply_tcp_options failed: {e}");
                continue;
            }
            return (socket, src);
        }
    }
}

/// An `allow-lan` setting. Clones share it, so running inbounds follow a
/// change.
#[derive(Clone, Debug)]
pub struct AllowLan(Arc<AtomicBool>);

impl AllowLan {
    pub fn get(&self) -> bool {
        self.0.load(Ordering::Relaxed)
    }

    pub fn set(&self, allow: bool) {
        self.0.store(allow, Ordering::Relaxed);
    }
}

impl From<bool> for AllowLan {
    fn from(allow: bool) -> Self {
        Self(Arc::new(AtomicBool::new(allow)))
    }
}

/// How long a listing of the host's addresses is trusted.
const LOCAL_ADDRS_TTL: Duration = Duration::from_secs(5);

/// With allow-lan off, only this host may use an inbound: its source is
/// loopback or one of its interface addresses. The connection's local address
/// is not compared, as TPROXY reports the original destination there and UDP
/// has none.
pub struct SourceFilter {
    allow_lan: AllowLan,
    local: Mutex<LocalAddrs>,
}

#[derive(Default)]
struct LocalAddrs {
    ips: Vec<HostAddr>,
    listed_at: Option<Instant>,
}

impl SourceFilter {
    pub fn new(allow_lan: impl Into<AllowLan>) -> Self {
        Self {
            allow_lan: allow_lan.into(),
            local: Default::default(),
        }
    }

    pub fn allows(&self, src: SocketAddr) -> bool {
        self.allows_at(host_addr(src), Instant::now(), list_local_ips)
    }

    /// Whether a transparent inbound on `listen` got a connection meant for
    /// itself, not a redirected one. Dialing `dst` would come back here.
    #[cfg(any(
        all(feature = "tproxy", any(target_os = "linux", target_os = "android")),
        all(feature = "redir", target_os = "linux")
    ))]
    pub fn is_listener(&self, listen: SocketAddr, dst: SocketAddr) -> bool {
        let (listen, dst) = (listen.to_canonical(), dst.to_canonical());
        listen.port() == dst.port()
            && if listen.ip().is_unspecified() {
                self.is_local_at(host_addr(dst), Instant::now(), list_local_ips)
            } else {
                listen.ip() == dst.ip()
            }
    }

    fn allows_at(
        &self,
        src: HostAddr,
        now: Instant,
        list: impl FnOnce() -> Vec<HostAddr>,
    ) -> bool {
        self.allow_lan.get() || self.is_local_at(src, now, list)
    }

    fn is_local_at(
        &self,
        addr: HostAddr,
        now: Instant,
        list: impl FnOnce() -> Vec<HostAddr>,
    ) -> bool {
        if addr.0.is_loopback() {
            return true;
        }
        {
            let local = self.local.lock().unwrap_or_else(|e| e.into_inner());
            // A stale listing may hold an address the host has since given
            // up, so it is never trusted, for known or unknown sources.
            if local
                .listed_at
                .is_some_and(|t| now.saturating_duration_since(t) < LOCAL_ADDRS_TTL)
            {
                return local.ips.contains(&addr);
            }
        }
        let ips = list();
        let is_local = ips.contains(&addr);
        *self.local.lock().unwrap_or_else(|e| e.into_inner()) = LocalAddrs {
            ips,
            listed_at: Some(now),
        };
        is_local
    }
}

/// A canonical address and, as link-local ones repeat across links, the index
/// of its interface (0 for any other address).
type HostAddr = (IpAddr, u32);

fn host_addr(addr: SocketAddr) -> HostAddr {
    match addr.to_canonical() {
        SocketAddr::V6(v6) if v6.ip().is_unicast_link_local() => {
            (IpAddr::V6(*v6.ip()), v6.scope_id())
        }
        addr => (addr.ip(), 0),
    }
}

fn list_local_ips() -> Vec<HostAddr> {
    use network_interface::{Addr, NetworkInterface, NetworkInterfaceConfig};
    match NetworkInterface::show() {
        Ok(ifaces) => ifaces
            .into_iter()
            .flat_map(|i| i.addr.into_iter().map(move |addr| (addr, i.index)))
            .map(|(addr, index)| {
                host_addr(match addr {
                    Addr::V4(v4) => (v4.ip, 0).into(),
                    Addr::V6(v6) => SocketAddrV6::new(v6.ip, 0, 0, index).into(),
                })
            })
            .collect(),
        Err(e) => {
            warn!("failed to list local addresses for allow-lan: {e}");
            Vec::new()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The source of a connection from `ip`, on interface `scope` if given.
    fn src(ip: &str, scope: u32) -> anyhow::Result<SocketAddr> {
        Ok(match ip.parse()? {
            IpAddr::V4(v4) => (v4, 1234).into(),
            IpAddr::V6(v6) => SocketAddrV6::new(v6, 1234, 0, scope).into(),
        })
    }

    #[test]
    fn without_allow_lan_only_this_host_is_allowed() -> anyhow::Result<()> {
        let local = [
            host_addr(src("192.168.1.10", 0)?),
            host_addr(src("2001:db8::10", 2)?),
            host_addr(src("fe80::1", 2)?),
        ];
        let filter = SourceFilter::new(false);
        let allows = |src| {
            filter.allows_at(host_addr(src), Instant::now(), || local.to_vec())
        };
        for (ip, scope) in [
            ("127.0.0.1", 0),
            ("::1", 0),
            ("::ffff:127.0.0.1", 0),
            ("192.168.1.10", 0),
            ("::ffff:192.168.1.10", 0),
            ("2001:db8::10", 0),
            ("fe80::1", 2),
        ] {
            assert!(allows(src(ip, scope)?), "{ip}%{scope}");
        }
        for (ip, scope) in [
            ("192.168.1.20", 0),
            ("::ffff:192.168.1.20", 0),
            ("2001:db8::20", 0),
            // The host has this one on another link.
            ("fe80::1", 3),
        ] {
            assert!(!allows(src(ip, scope)?), "{ip}%{scope}");
        }
        Ok(())
    }

    #[test]
    fn stale_listing_is_relisted_before_accepting() -> anyhow::Result<()> {
        let filter = SourceFilter::new(false);
        let t0 = Instant::now();
        let own = host_addr(src("192.168.1.10", 0)?);
        assert!(filter.allows_at(own, t0, || vec![own]));

        // Fresh listing: answered from the cache.
        let no_list = || -> Vec<HostAddr> { panic!("listed while fresh") };
        assert!(filter.allows_at(own, t0 + Duration::from_secs(1), no_list));
        let other = host_addr(src("192.168.1.20", 0)?);
        assert!(!filter.allows_at(other, t0, no_list));

        // The host dropped the address: a stale entry no longer admits it.
        let later = t0 + LOCAL_ADDRS_TTL;
        assert!(!filter.allows_at(own, later, Vec::new));

        // Loopback never needs a listing.
        let loopback = host_addr(src("127.0.0.1", 0)?);
        assert!(filter.allows_at(loopback, later + LOCAL_ADDRS_TTL * 3, no_list));
        Ok(())
    }

    #[cfg(any(
        all(feature = "tproxy", any(target_os = "linux", target_os = "android")),
        all(feature = "redir", target_os = "linux")
    ))]
    #[test]
    fn own_listener_is_told_from_redirected_targets() -> anyhow::Result<()> {
        let filter = SourceFilter::new(true);
        for (listen, dst, expected) in [
            ("0.0.0.0:7895", "127.0.0.1:7895", true),
            ("[::]:7895", "[::ffff:127.0.0.1]:7895", true),
            ("127.0.0.1:7895", "127.0.0.1:7895", true),
            // TEST-NET-3 is never a local address.
            ("0.0.0.0:7895", "203.0.113.7:7895", false),
            ("0.0.0.0:7895", "127.0.0.1:80", false),
            ("127.0.0.1:7895", "127.0.0.2:7895", false),
        ] {
            let is_listener = filter.is_listener(listen.parse()?, dst.parse()?);
            assert_eq!(is_listener, expected, "{listen} {dst}");
        }
        Ok(())
    }

    #[test]
    fn a_running_filter_follows_the_setting() -> anyhow::Result<()> {
        let allow_lan = AllowLan::from(false);
        let filter = SourceFilter::new(allow_lan.clone());
        // TEST-NET-3 is never a local address.
        let foreign = src("203.0.113.7", 0)?;
        assert!(!filter.allows(foreign));
        allow_lan.set(true);
        assert!(filter.allows(foreign));
        allow_lan.set(false);
        assert!(!filter.allows(foreign));
        assert!(filter.allows(src("127.0.0.1", 0)?));
        Ok(())
    }
}
