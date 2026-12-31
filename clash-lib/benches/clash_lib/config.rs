//! Config loading, which runs at startup and on every reload or
//! subscription update.

use std::{fmt::Write, str::FromStr, sync::LazyLock};

use clash_lib::{ClashConfigDef, ClashRuntimeConfig};
use divan::{Bencher, black_box};

const PROXIES_PER_TYPE: usize = 50;
const RULES: usize = 2000;

/// A config shaped like a subscription: many proxies, a few groups and a
/// long rule list.
static SUBSCRIPTION: LazyLock<String> = LazyLock::new(|| {
    let mut names = Vec::new();
    let mut s = String::from(
        "mixed-port: 7890\nmode: rule\nlog-level: warning\ndns:\n  enable: true\n  \
         nameserver:\n    - 223.5.5.5\n    - https://dns.google/dns-query\nproxies:\n",
    );
    for i in 0..PROXIES_PER_TYPE {
        let uuid = format!("b831381d-6324-4d53-ad4f-{i:012}");
        names.push(format!("vmess-{i}"));
        let _ = writeln!(
            s,
            "  - {{ name: vmess-{i}, type: vmess, server: vmess{i}.example.com, \
             port: 443, uuid: {uuid}, alterId: 0, cipher: auto, tls: true, \
             network: ws, ws-opts: {{ path: /ws, headers: {{ Host: \
             vmess{i}.example.com }} }} }}"
        );
        names.push(format!("vless-{i}"));
        let _ = writeln!(
            s,
            "  - {{ name: vless-{i}, type: vless, server: vless{i}.example.com, \
             port: 443, uuid: {uuid}, tls: true, network: grpc, udp: true, \
             grpc-opts: {{ grpc-service-name: GunService }} }}"
        );
        names.push(format!("trojan-{i}"));
        let _ = writeln!(
            s,
            "  - {{ name: trojan-{i}, type: trojan, server: trojan{i}.example.com, \
             port: 443, password: password-{i}, sni: trojan{i}.example.com, udp: \
             true, alpn: [h2, http/1.1] }}"
        );
    }
    let members = names.join(", ");
    let _ = write!(
        s,
        "proxy-groups:\n  - {{ name: Proxy, type: select, proxies: [Auto, Fallback, \
         DIRECT, {members}] }}\n  - {{ name: Auto, type: url-test, proxies: \
         [{members}], url: 'http://www.gstatic.com/generate_204', interval: 300 }}\n  \
         - {{ name: Fallback, type: fallback, proxies: [{members}], url: \
         'http://www.gstatic.com/generate_204', interval: 300 }}\nrules:\n"
    );
    for i in 0..RULES {
        let _ = match i % 4 {
            0 => writeln!(s, "  - DOMAIN-SUFFIX,site{i}.com,Proxy"),
            1 => writeln!(s, "  - DOMAIN,www.site{i}.net,DIRECT"),
            2 => writeln!(s, "  - DOMAIN-KEYWORD,keyword{i},Auto"),
            _ => writeln!(
                s,
                "  - IP-CIDR,10.{}.{}.0/24,DIRECT,no-resolve",
                i / 256,
                i % 256
            ),
        };
    }
    s.push_str("  - MATCH,Proxy\n");
    s
});

fn parse_config(yaml: &str) -> clash_lib::Result<ClashConfigDef> {
    ClashConfigDef::from_str(yaml)
}

fn convert_config(def: ClashConfigDef) -> clash_lib::Result<ClashRuntimeConfig> {
    ClashRuntimeConfig::try_from(def)
}

#[divan::bench]
fn parse_yaml(bencher: Bencher) {
    let yaml = SUBSCRIPTION.as_str();
    bencher.bench(|| {
        crate::ok_or_fail(parse_config(black_box(yaml)), "parse subscription config")
    });
}

#[divan::bench]
fn convert(bencher: Bencher) {
    let yaml = SUBSCRIPTION.as_str();
    bencher
        .with_inputs(|| {
            crate::ok_or_fail(parse_config(yaml), "parse subscription config")
        })
        .bench_values(|def| {
            crate::ok_or_fail(convert_config(def), "convert subscription config")
        });
}
