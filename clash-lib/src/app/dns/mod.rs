use async_trait::async_trait;

use std::fmt::Debug;

use hickory_proto::op;
use std::sync::Arc;

#[cfg(test)]
use mockall::automock;

pub mod config;
mod dhcp;
mod dns_client;
mod fakeip;
mod filters;
mod helper;
pub mod resolver;
mod rule_dispatch;
mod rule_sets;
mod runtime;
mod server;

pub use config::{Config, EdnsClientSubnet};

pub use filters::PendingMmdb;
pub use rule_dispatch::RuleDispatch;
pub use rule_sets::RuleSets;

pub use resolver::{EnhancedResolver, SystemResolver};

pub use server::DnsRunner;
#[cfg(any(
    feature = "tun",
    all(feature = "tproxy", any(target_os = "linux", target_os = "android"))
))]
pub use server::exchange_with_resolver;

#[async_trait]
pub trait Client: Sync + Send + Debug {
    /// used to identify the client for logging
    fn id(&self) -> String;
    async fn exchange(&self, msg: &op::Message) -> anyhow::Result<op::Message>;

    /// Drop any established upstream connection so the next exchange opens
    /// a new one.
    async fn reset(&self) {}
}

type ThreadSafeDNSClient = Arc<dyn Client>;

pub enum ResolverKind {
    Clash,
    System,
}

pub type ThreadSafeDNSResolver = Arc<dyn ClashResolver>;

/// A implementation of "anti-poisoning" Resolver
/// it can hold multiple clients in different protocols
/// each client can also hold a "default_resolver"
/// in case they need to resolve DoH in domain names etc.
#[cfg_attr(test, automock)]
#[async_trait]
pub trait ClashResolver: Sync + Send {
    async fn resolve(
        &self,
        host: &str,
        enhanced: bool,
    ) -> anyhow::Result<Option<std::net::IpAddr>>;
    async fn resolve_v4(
        &self,
        host: &str,
        enhanced: bool,
    ) -> anyhow::Result<Option<std::net::Ipv4Addr>>;
    async fn resolve_v6(
        &self,
        host: &str,
        enhanced: bool,
    ) -> anyhow::Result<Option<std::net::Ipv6Addr>>;

    /// Resolve all IPv4 and IPv6 addresses for Happy Eyeballs dual-stack racing
    /// (RFC 8305).
    async fn resolve_all(
        &self,
        host: &str,
        enhanced: bool,
    ) -> anyhow::Result<Vec<std::net::IpAddr>> {
        if let Some(ip) = parse_ip_literal(host) {
            return Ok(vec![ip]);
        }
        if self.ipv6() {
            let (v6, v4) = tokio::join!(
                self.resolve_v6(host, enhanced),
                self.resolve_v4(host, enhanced),
            );
            // Preserve a failed dual-stack lookup. Returning an empty success
            // makes DIRECT issue the same two timed-out questions again.
            let (v6, v4) = match (v6, v4) {
                (Err(_), Err(err)) => return Err(err),
                results => results,
            };
            let mut addrs = Vec::new();
            if let Ok(Some(v6)) = v6 {
                addrs.push(std::net::IpAddr::V6(v6));
            }
            if let Ok(Some(v4)) = v4 {
                addrs.push(std::net::IpAddr::V4(v4));
            }
            Ok(addrs)
        } else {
            match self.resolve_v4(host, enhanced).await? {
                Some(v4) => Ok(vec![std::net::IpAddr::V4(v4)]),
                None => Ok(Vec::new()),
            }
        }
    }

    async fn cached_for(&self, ip: std::net::IpAddr) -> Option<String>;

    /// Used for DNS Server
    async fn exchange(&self, message: &op::Message) -> anyhow::Result<op::Message>;

    /// Like `exchange`, but never answers from the response cache.
    async fn exchange_uncached(
        &self,
        message: &op::Message,
    ) -> anyhow::Result<op::Message> {
        self.exchange(message).await
    }

    /// Only used for look up fake IP
    async fn reverse_lookup(&self, ip: std::net::IpAddr) -> Option<String>;
    async fn is_fake_ip(&self, ip: std::net::IpAddr) -> bool;
    /// Whether `ip` falls within the resolver's allocatable fake-IP lease
    /// range, even if its mapping has been evicted or flushed from the store.
    async fn is_fake_ip_range(&self, _ip: std::net::IpAddr) -> bool {
        false
    }
    fn fake_ip_enabled(&self) -> bool;
    /// Whether `host` is eligible for a fake IP. This includes names set in
    /// `hosts`: their upstream service records could bypass that override.
    async fn answers_with_fake_ip(&self, _host: &str) -> bool {
        false
    }

    /// The reply to an A or AAAA query from `hosts` or the fake-IP pool. `None`
    /// means the query has to be forwarded upstream.
    async fn local_response(&self, _request: &op::Message) -> Option<op::Message> {
        None
    }

    fn ipv6(&self) -> bool;
    fn set_ipv6(&self, enable: bool);

    fn kind(&self) -> ResolverKind;

    /// Asks `proxy-server-nameserver`, if it is set. See
    /// [`proxy_server_resolver`].
    fn proxy_server_resolver(&self) -> Option<ThreadSafeDNSResolver> {
        None
    }

    /// Clear all in-memory caches (DNS response cache, reverse lookup cache).
    /// Called under memory pressure to free RSS.  Default no-op for resolvers
    /// that don't cache (e.g. SystemResolver).
    async fn clear_cache(&self) {}

    /// Called when the rule provider `name` has new rules, as answers cached
    /// before that may come from the wrong nameserver.
    async fn rule_set_loaded(&self, _name: &str) {}

    /// Drop established upstream connections, e.g. after the network changed.
    async fn reset_connections(&self) {}

    /// Clear all fake-ip mappings. Default no-op for resolvers without fake-ip.
    async fn flush_fakeip(&self) {}
}

/// The resolver that a proxy uses for the address of its own server, as opposed
/// to the destinations of its connections.
pub fn proxy_server_resolver(
    resolver: &ThreadSafeDNSResolver,
) -> ThreadSafeDNSResolver {
    resolver
        .proxy_server_resolver()
        .unwrap_or_else(|| resolver.clone())
}

/// Returns the IP address if `host` is a valid IP literal, otherwise `None`.
/// Used by resolvers to short-circuit DNS resolution for IP literals.
pub(crate) fn parse_ip_literal(host: &str) -> Option<std::net::IpAddr> {
    host.parse().ok()
}

/// Canonical form for destinations, routing rules and every domain key the DNS
/// module matches on (hosts, nameserver-policy, fallback-filter domains,
/// fake-ip filters): Punycode in lowercase with one trailing root dot removed.
/// DNS names are case-insensitive and clients may randomize case (0x20
/// encoding).
pub(crate) fn normalize_domain(domain: &str) -> String {
    let mut domain = punycode(domain).unwrap_or_else(|| domain.to_owned());
    if domain.ends_with('.') {
        domain.pop();
    }
    domain.make_ascii_lowercase();
    domain
}

/// `domain` with its non-ASCII labels in Punycode. Each label on its own: a
/// wildcard is not valid next to a right-to-left label.
pub(crate) fn punycode(domain: &str) -> Option<String> {
    if domain.is_ascii() {
        return Some(domain.to_owned());
    }
    let dots = ['.', '\u{3002}', '\u{ff0e}', '\u{ff61}'];
    let labels = domain.split(dots).map(|label| {
        if label.is_ascii() {
            return Some(label.to_owned());
        }
        // STD3 rejects symbols: a full-width one must not become a wildcard.
        let deny = idna::AsciiDenyList::STD3;
        let ascii = idna::domain_to_ascii_cow(label.as_bytes(), deny).ok()?;
        // Invisible characters alone convert to nothing.
        (!ascii.is_empty()).then(|| ascii.into_owned())
    });
    Some(labels.collect::<Option<Vec<_>>>()?.join("."))
}

/// A normalized `domain` as people read it, if that differs. For rules that
/// hold a part of a name: Punycode only covers whole labels.
pub(crate) fn unicode_domain(domain: &str) -> Option<String> {
    domain
        .contains("xn--")
        .then(|| idna::domain_to_unicode(domain).0)
}

#[cfg(test)]
mod normalize_domain_tests {
    use super::normalize_domain;

    #[test]
    fn lowercases_and_strips_root_dot() {
        assert_eq!(normalize_domain("WwW.Example.COM."), "www.example.com");
        assert_eq!(normalize_domain("+.Example.com"), "+.example.com");
        assert_eq!(normalize_domain("example.com"), "example.com");
    }

    #[test]
    fn converts_to_punycode() {
        for (domain, expected) in [
            ("\u{4f8b}\u{5b50}.Test.", "xn--fsqu00a.test"),
            ("+.B\u{dc}CHER.test", "+.xn--bcher-kva.test"),
            ("_dns.b\u{fc}cher.test", "_dns.xn--bcher-kva.test"),
            ("+.\u{645}\u{62b}\u{627}\u{644}.test", "+.xn--mgbh0fb.test"),
            ("XN--bcher-KVA.test", "xn--bcher-kva.test"),
            // A full-width slash, and nothing but an invisible character
            ("a\u{ff0f}b.test", "a\u{ff0f}b.test"),
            ("\u{ad}", "\u{ad}"),
        ] {
            assert_eq!(normalize_domain(domain), expected);
        }
    }
}
