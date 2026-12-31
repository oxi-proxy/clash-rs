//! Rule matching, which runs for every new connection and UDP session.

use std::{collections::HashMap, net::IpAddr, sync::LazyLock};

use clash_lib::bench::{Router, Session, SocksAddr};
use divan::{Bencher, black_box};
use futures::executor::block_on;

const DOMAIN_SUFFIX_RULES: usize = 2000;
const DOMAIN_KEYWORD_RULES: usize = 50;
const IP_CIDR_RULES: usize = 500;

/// A rule list shaped like a large subscription: domain rules first, then
/// IP rules, then the final MATCH.
fn rules() -> Vec<String> {
    let mut rules = vec![
        "DOMAIN,ads.example.net,REJECT".to_owned(),
        r"DOMAIN-REGEX,^tracker[0-9]+\.example\.org$,REJECT".to_owned(),
    ];
    rules.extend(
        (0..DOMAIN_SUFFIX_RULES).map(|i| format!("DOMAIN-SUFFIX,site{i}.com,PROXY")),
    );
    rules.extend(
        (0..DOMAIN_KEYWORD_RULES)
            .map(|i| format!("DOMAIN-KEYWORD,keyword{i},PROXY")),
    );
    rules.extend((0..IP_CIDR_RULES).map(|i| {
        format!("IP-CIDR,10.{}.{}.0/24,DIRECT,no-resolve", i / 256, i % 256)
    }));
    rules.push("IP-CIDR,203.0.113.0/24,DIRECT".to_owned());
    rules.push("MATCH,PROXY".to_owned());
    rules
}

static ROUTER: LazyLock<Router> = LazyLock::new(|| {
    let hosts = HashMap::from([(
        "unlisted.example".to_owned(),
        "203.0.113.7".parse::<IpAddr>().expect("valid IP"),
    )]);
    Router::new(&rules(), hosts).expect("rules are valid")
});

/// The case names say which rule matches.
const CASES: &[(&str, &str, &str)] = &[
    ("domain_suffix_middle", "www.site1000.com:443", "PROXY"),
    ("domain_suffix_last", "cdn.site1999.com:443", "PROXY"),
    ("resolved_ip_cidr", "unlisted.example:443", "DIRECT"),
    ("ip_match", "198.51.100.1:443", "PROXY"),
];

#[divan::bench(args = ["domain_suffix_middle", "domain_suffix_last", "resolved_ip_cidr", "ip_match"])]
fn match_route(bencher: Bencher, case: &str) {
    let router = &*ROUTER;
    let Some(&(_, destination, target)) =
        CASES.iter().find(|(name, ..)| *name == case)
    else {
        panic!("unknown case {case}");
    };
    let destination: SocksAddr = destination.parse().expect("valid address");
    let session = || {
        let mut sess = Session::default();
        sess.destination = destination.clone();
        sess
    };
    assert_eq!(block_on(router.match_route(&mut session())), target);

    bencher.with_inputs(session).bench_local_refs(|sess| {
        black_box(block_on(router.match_route(sess)).len())
    });
}
