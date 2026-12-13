use std::{
    io,
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex},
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
        allow_lan: bool,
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
            if !self.sources.allows(src.ip()) {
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

/// How long a listing of the host's addresses is trusted.
const LOCAL_ADDRS_TTL: Duration = Duration::from_secs(5);

/// With allow-lan off, only this host may use an inbound: its source is
/// loopback or one of its interface addresses. The connection's local address
/// is not compared, as TPROXY reports the original destination there and UDP
/// has none.
pub struct SourceFilter {
    allow_lan: bool,
    local: Mutex<LocalAddrs>,
}

#[derive(Default)]
struct LocalAddrs {
    ips: Vec<IpAddr>,
    listed_at: Option<Instant>,
}

impl SourceFilter {
    pub fn new(allow_lan: bool) -> Self {
        Self {
            allow_lan,
            local: Default::default(),
        }
    }

    pub fn allows(&self, src: IpAddr) -> bool {
        self.allows_at(src, Instant::now(), list_local_ips)
    }

    fn allows_at(
        &self,
        src: IpAddr,
        now: Instant,
        list: impl FnOnce() -> Vec<IpAddr>,
    ) -> bool {
        let src = src.to_canonical();
        if is_allowed_source(self.allow_lan, src, &[]) {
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
                return is_allowed_source(false, src, &local.ips);
            }
        }
        let ips = list();
        let allowed = is_allowed_source(false, src, &ips);
        *self.local.lock().unwrap_or_else(|e| e.into_inner()) = LocalAddrs {
            ips,
            listed_at: Some(now),
        };
        allowed
    }
}

fn list_local_ips() -> Vec<IpAddr> {
    use network_interface::{Addr, NetworkInterface, NetworkInterfaceConfig};
    match NetworkInterface::show() {
        Ok(ifaces) => ifaces
            .into_iter()
            .flat_map(|i| i.addr)
            .map(|addr| match addr {
                Addr::V4(v4) => IpAddr::V4(v4.ip),
                Addr::V6(v6) => IpAddr::V6(v6.ip).to_canonical(),
            })
            .collect(),
        Err(e) => {
            warn!("failed to list local addresses for allow-lan: {e}");
            Vec::new()
        }
    }
}

/// Whether `src` may use the inbound: anyone with allow-lan, otherwise only
/// loopback and this host's own addresses (`local`, canonical).
fn is_allowed_source(allow_lan: bool, src: IpAddr, local: &[IpAddr]) -> bool {
    let src = src.to_canonical();
    allow_lan || src.is_loopback() || local.contains(&src)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn without_allow_lan_only_this_host_is_allowed() {
        let local = [ip("192.168.1.10"), ip("2001:db8::10")];
        for src in [
            "127.0.0.1",
            "::1",
            "192.168.1.10",
            "::ffff:192.168.1.10",
            "::ffff:127.0.0.1",
            "2001:db8::10",
        ] {
            assert!(is_allowed_source(false, ip(src), &local), "{src}");
        }
        for src in ["192.168.1.20", "::ffff:192.168.1.20", "2001:db8::20"] {
            assert!(!is_allowed_source(false, ip(src), &local), "{src}");
        }
    }

    #[test]
    fn with_allow_lan_anyone_is_allowed() {
        assert!(is_allowed_source(true, ip("192.168.1.20"), &[]));
        assert!(is_allowed_source(true, ip("::ffff:10.0.0.1"), &[]));
    }

    #[test]
    fn stale_listing_is_relisted_before_accepting() {
        let filter = SourceFilter::new(false);
        let t0 = Instant::now();
        let own = ip("192.168.1.10");
        assert!(filter.allows_at(own, t0, || vec![own]));

        // Fresh listing: answered from the cache.
        let no_list = || -> Vec<IpAddr> { panic!("listed while fresh") };
        assert!(filter.allows_at(own, t0 + Duration::from_secs(1), no_list));
        assert!(!filter.allows_at(ip("192.168.1.20"), t0, no_list));

        // The host dropped the address: a stale entry no longer admits it.
        let later = t0 + LOCAL_ADDRS_TTL;
        assert!(!filter.allows_at(own, later, Vec::new));

        // Loopback never needs a listing.
        assert!(filter.allows_at(
            ip("127.0.0.1"),
            later + LOCAL_ADDRS_TTL * 3,
            no_list
        ));
    }

    #[test]
    fn filter_accepts_loopback_and_rejects_foreign_sources() {
        let filter = SourceFilter::new(false);
        assert!(filter.allows(ip("127.0.0.1")));
        // TEST-NET-3 is never a local address.
        assert!(!filter.allows(ip("203.0.113.7")));
        assert!(!filter.allows(ip("203.0.113.8")));
        assert!(SourceFilter::new(true).allows(ip("203.0.113.7")));
    }
}
