use std::{
    net,
    sync::{Arc, OnceLock},
};

use super::{
    RuleSets,
    config::{FallbackFilter, FallbackMatcher, FallbackRule},
    normalize_domain,
};
use crate::common::{mmdb::MmdbLookup, trie};
use tracing::warn;

pub trait FallbackIPFilter: Sync + Send {
    fn apply(&self, ip: &net::IpAddr) -> bool;
}

/// A shared, lazily-populated MMDB handle.  The `OnceLock` starts empty and is
/// filled in after the `OutboundManager` (and its full outbound registry) is
/// ready, so that any MMDB download can use proxy groups if needed.
pub type PendingMmdb = Arc<OnceLock<MmdbLookup>>;

pub struct GeoIPFilter(String, Option<PendingMmdb>);

impl GeoIPFilter {
    pub fn new(code: &str, mmdb: Option<PendingMmdb>) -> Self {
        Self(code.to_owned(), mmdb)
    }
}

impl FallbackIPFilter for GeoIPFilter {
    /// Returns `true` when the main resolver's answer `ip` should be treated
    /// as polluted. As in mihomo, only a public IP whose country is known and
    /// differs from the configured code counts; private (LAN/intranet)
    /// addresses and IPs the MMDB has no country for are trusted.
    fn apply(&self, ip: &net::IpAddr) -> bool {
        if is_private_ip(ip) {
            return false;
        }
        // When the OnceLock is not yet populated (e.g. during startup before
        // the MMDB is loaded) nothing can be judged, so keep the permissive
        // default that lets public IPs through to the fallback resolver.
        let Some(mmdb) = self.1.as_ref().and_then(|lock| lock.get()) else {
            return true;
        };
        match mmdb.lookup_country(*ip) {
            Ok(country) => {
                !country.country_code.is_empty()
                    && !country.country_code.eq_ignore_ascii_case(&self.0)
            }
            Err(_) => false,
        }
    }
}

/// Private-use ranges: RFC 1918, CGNAT (RFC 6598), link-local and IPv6 ULA.
fn is_private_ip(ip: &net::IpAddr) -> bool {
    match ip {
        net::IpAddr::V4(v4) => {
            let [a, b, ..] = v4.octets();
            v4.is_private() || v4.is_link_local() || (a == 100 && (b & 0xc0) == 64)
        }
        net::IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => is_private_ip(&net::IpAddr::V4(v4)),
            None => {
                let first = v6.segments()[0];
                (first & 0xfe00) == 0xfc00 || (first & 0xffc0) == 0xfe80
            }
        },
    }
}

pub struct IPNetFilter(ipnet::IpNet);

impl IPNetFilter {
    pub fn new(ipnet: ipnet::IpNet) -> Self {
        Self(ipnet)
    }
}

impl FallbackIPFilter for IPNetFilter {
    fn apply(&self, ip: &net::IpAddr) -> bool {
        self.0.contains(ip)
    }
}

pub struct DomainFilter(trie::StringTrie<Option<String>>);

impl DomainFilter {
    pub fn new(domains: Vec<&str>) -> Self {
        let mut f = DomainFilter(trie::StringTrie::new());
        for d in domains {
            f.0.insert(&normalize_domain(d), Arc::new(None));
        }
        f
    }

    fn apply(&self, domain: &str) -> bool {
        self.0.search(&normalize_domain(domain)).is_some()
    }
}

/// Whose answer to use for a query.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    Nameserver,
    Fallback,
    /// Depends on the IP the main nameservers return.
    NeedIp,
}

/// Runtime form of `dns.fallback-filter`.
pub enum FallbackSelector {
    Legacy {
        domains: DomainFilter,
        ips: Vec<Box<dyn FallbackIPFilter>>,
    },
    Rules {
        rules: Vec<FallbackRule>,
        mmdb: Option<PendingMmdb>,
        rule_sets: RuleSets,
    },
}

impl Default for FallbackSelector {
    fn default() -> Self {
        Self::Legacy {
            domains: DomainFilter::new(vec![]),
            ips: vec![],
        }
    }
}

impl FallbackSelector {
    pub fn new(
        filter: &FallbackFilter,
        mmdb: Option<PendingMmdb>,
        rule_sets: RuleSets,
    ) -> Self {
        let filter = match filter {
            FallbackFilter::Legacy(filter) => filter,
            FallbackFilter::Rules(rules) => {
                if mmdb.is_none()
                    && rules
                        .iter()
                        .any(|x| matches!(x.matcher, FallbackMatcher::GeoIp(_)))
                {
                    warn!(
                        "dns.fallback-filter: GEOIP rules never match because \
                         `mmdb` is not set"
                    );
                }
                return Self::Rules {
                    rules: rules.clone(),
                    mmdb,
                    rule_sets,
                };
            }
        };
        let mut ips: Vec<Box<dyn FallbackIPFilter>> = vec![];
        if filter.geo_ip {
            ips.push(Box::new(GeoIPFilter::new(&filter.geo_ip_code, mmdb)));
        }
        for subnet in filter.ip_cidr.iter().flatten() {
            ips.push(Box::new(IPNetFilter::new(*subnet)));
        }
        Self::Legacy {
            domains: DomainFilter::new(
                filter.domain.iter().map(String::as_str).collect(),
            ),
            ips,
        }
    }

    /// Whether the rule set `name` affects the decision.
    pub fn uses_rule_set(&self, name: &str) -> bool {
        let Self::Rules { rules, .. } = self else {
            return false;
        };
        rules.iter().any(|rule| {
            matches!(
                &rule.matcher,
                FallbackMatcher::DomainRuleSet(x) | FallbackMatcher::IpRuleSet(x)
                    if x == name
            )
        })
    }

    /// `ip` is the main nameservers' answer, `None` before they are queried.
    /// Never returns `NeedIp` when `ip` is given.
    pub fn decide(&self, domain: &str, ip: Option<net::IpAddr>) -> Decision {
        match self {
            Self::Legacy { domains, ips } => {
                if domains.apply(domain) {
                    return Decision::Fallback;
                }
                match ip {
                    None => Decision::NeedIp,
                    Some(ip) if ips.iter().any(|f| f.apply(&ip)) => {
                        Decision::Fallback
                    }
                    Some(_) => Decision::Nameserver,
                }
            }
            Self::Rules {
                rules,
                mmdb,
                rule_sets,
            } => {
                let domain = normalize_domain(domain);
                for rule in rules {
                    let matched = match (&rule.matcher, ip) {
                        (FallbackMatcher::Any, _) => true,
                        (FallbackMatcher::Domain(x), _) => domain == *x,
                        (FallbackMatcher::DomainSuffix(x), _) => domain
                            .strip_suffix(x.as_str())
                            .is_some_and(|x| x.is_empty() || x.ends_with('.')),
                        (FallbackMatcher::DomainRuleSet(x), _) => {
                            rule_sets.matches(std::slice::from_ref(x), &domain)
                        }
                        // Later rules must wait for this one.
                        (_, None) => return Decision::NeedIp,
                        (FallbackMatcher::IpCidr(x), Some(ip)) => x.contains(&ip),
                        (FallbackMatcher::IpRuleSet(x), Some(ip)) => {
                            rule_sets.matches_ip(std::slice::from_ref(x), ip)
                        }
                        (FallbackMatcher::GeoIp(code), Some(ip)) => mmdb
                            .as_ref()
                            .and_then(|lock| lock.get())
                            .and_then(|mmdb| mmdb.lookup_country(ip).ok())
                            .is_some_and(|x| {
                                x.country_code.eq_ignore_ascii_case(code)
                            }),
                    };
                    if matched {
                        return if rule.fallback {
                            Decision::Fallback
                        } else {
                            Decision::Nameserver
                        };
                    }
                }
                unreachable!("the last rule is MATCH")
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::common::mmdb::{MmdbLookupCountry, MockMmdbLookupTrait};

    fn mmdb() -> PendingMmdb {
        let mut mmdb = MockMmdbLookupTrait::new();
        mmdb.expect_lookup_country().returning(|ip| {
            let code = match ip.to_string().as_str() {
                "1.2.4.8" => "CN",
                "8.8.8.8" => "US",
                // the MMDB has a record but no ISO code
                "203.0.113.1" => "",
                _ => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::NotFound,
                        "country not found",
                    ));
                }
            };
            Ok(MmdbLookupCountry {
                country_code: code.to_owned(),
            })
        });
        let lock = Arc::new(OnceLock::new());
        let _ = lock.set(Arc::new(mmdb) as MmdbLookup);
        lock
    }

    #[test]
    fn geoip_filter_only_flags_known_foreign_public_ips() {
        let f = GeoIPFilter::new("CN", Some(mmdb()));
        let polluted = |ip: &str| f.apply(&ip.parse().unwrap());

        assert!(polluted("8.8.8.8"));
        assert!(!polluted("1.2.4.8"));
        // unknown country / no ISO code
        assert!(!polluted("198.51.100.1"));
        assert!(!polluted("203.0.113.1"));
        // LAN / intranet answers
        for ip in [
            "10.0.0.1",
            "172.16.5.4",
            "192.168.1.1",
            "100.64.0.1",
            "169.254.1.1",
            "fd00::1",
            "fe80::1",
            "::ffff:192.168.1.1",
        ] {
            assert!(!polluted(ip), "{ip}");
        }
    }

    #[test]
    fn geoip_filter_without_mmdb_still_trusts_private_ips() {
        let f = GeoIPFilter::new("CN", Some(Arc::new(OnceLock::new())));
        assert!(f.apply(&"8.8.8.8".parse().unwrap()));
        assert!(!f.apply(&"192.168.1.1".parse().unwrap()));
    }

    #[test]
    fn domain_filter_is_case_insensitive() {
        let f = DomainFilter::new(vec!["+.Google.com"]);
        assert!(f.apply("WWW.GOOGLE.COM"));
        assert!(f.apply("google.com."));
        assert!(!f.apply("example.com"));
    }

    #[test]
    fn rules_apply_in_order_and_wait_for_the_ip() {
        use Decision::*;
        use FallbackMatcher as M;

        let rule = |matcher, fallback| FallbackRule { matcher, fallback };
        let rules = FallbackFilter::Rules(vec![
            rule(M::Domain("lan.test".into()), false),
            rule(M::DomainSuffix("google.com".into()), true),
            rule(M::IpCidr("1.2.4.0/24".parse().unwrap()), true),
            rule(M::DomainSuffix("late.test".into()), false),
            rule(M::GeoIp("cn".into()), false),
            rule(M::Any, true),
        ]);
        let f = FallbackSelector::new(&rules, Some(mmdb()), RuleSets::default());
        let decide = |domain, ip: &str| f.decide(domain, Some(ip.parse().unwrap()));

        assert_eq!(f.decide("LAN.test.", None), Nameserver);
        assert_eq!(f.decide("www.Google.com", None), Fallback);
        assert_eq!(f.decide("google.com", None), Fallback);
        assert_eq!(f.decide("notgoogle.com", None), NeedIp);
        // The earlier IP rule decides first.
        assert_eq!(f.decide("late.test", None), NeedIp);
        assert_eq!(decide("late.test", "1.2.4.8"), Fallback);
        assert_eq!(decide("late.test", "8.8.8.8"), Nameserver);
        assert_eq!(decide("a.test", "8.8.8.8"), Fallback);

        let rules = FallbackFilter::Rules(vec![
            rule(M::GeoIp("cn".into()), false),
            rule(M::Any, true),
        ]);
        let ip = Some("1.2.4.8".parse().unwrap());
        for (mmdb, expected) in [
            (Some(mmdb()), Nameserver),
            (Some(Arc::new(OnceLock::new())), Fallback),
            (None, Fallback),
        ] {
            let f = FallbackSelector::new(&rules, mmdb, RuleSets::default());
            assert_eq!(f.decide("a.test", ip), expected);
        }
    }
}
