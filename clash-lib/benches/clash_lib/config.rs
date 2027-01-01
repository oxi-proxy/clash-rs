//! Config loading, which runs at startup and on every reload or
//! subscription update.

use std::{str::FromStr, sync::LazyLock};

use clash_lib::{ClashConfigDef, ClashRuntimeConfig};
use divan::{Bencher, black_box};
use serde_json::json;

const PROXIES_PER_TYPE: usize = 50;
const RULES: usize = 2000;

/// Builds a subscription-shaped YAML config: many proxies, a few groups, and a
/// long rule list.
fn build_subscription_yaml() -> anyhow::Result<String> {
    let mut proxies = Vec::with_capacity(PROXIES_PER_TYPE * 3);
    let mut members = Vec::with_capacity(PROXIES_PER_TYPE * 3);

    for i in 0..PROXIES_PER_TYPE {
        let uuid = format!("b831381d-6324-4d53-ad4f-{i:012}");
        let vmess = format!("vmess-{i}");
        let vless = format!("vless-{i}");
        let trojan = format!("trojan-{i}");

        proxies.push(json!({
            "name": vmess,
            "type": "vmess",
            "server": format!("vmess{i}.example.com"),
            "port": 443,
            "uuid": uuid,
            "alterId": 0,
            "cipher": "auto",
            "tls": true,
            "network": "ws",
            "ws-opts": {
                "path": "/ws",
                "headers": { "Host": format!("vmess{i}.example.com") },
            },
        }));
        proxies.push(json!({
            "name": vless,
            "type": "vless",
            "server": format!("vless{i}.example.com"),
            "port": 443,
            "uuid": uuid,
            "tls": true,
            "network": "grpc",
            "udp": true,
            "grpc-opts": { "grpc-service-name": "GunService" },
        }));
        proxies.push(json!({
            "name": trojan,
            "type": "trojan",
            "server": format!("trojan{i}.example.com"),
            "port": 443,
            "password": format!("password-{i}"),
            "sni": format!("trojan{i}.example.com"),
            "udp": true,
            "alpn": ["h2", "http/1.1"],
        }));
        members.extend([vmess, vless, trojan]);
    }

    let select_proxies: Vec<&str> = ["Auto", "Fallback", "DIRECT"]
        .into_iter()
        .chain(members.iter().map(String::as_str))
        .collect();

    let mut rules: Vec<String> = (0..RULES)
        .map(|i| match i % 4 {
            0 => format!("DOMAIN-SUFFIX,site{i}.com,Proxy"),
            1 => format!("DOMAIN,www.site{i}.net,DIRECT"),
            2 => format!("DOMAIN-KEYWORD,keyword{i},Auto"),
            _ => {
                format!("IP-CIDR,10.{}.{}.0/24,DIRECT,no-resolve", i / 256, i % 256)
            }
        })
        .collect();
    rules.push("MATCH,Proxy".to_owned());

    let doc = json!({
        "mixed-port": 7890,
        "mode": "rule",
        "log-level": "warning",
        "dns": {
            "enable": true,
            "nameserver": ["223.5.5.5", "https://dns.google/dns-query"],
        },
        "proxies": proxies,
        "proxy-groups": [
            { "name": "Proxy", "type": "select", "proxies": select_proxies },
            {
                "name": "Auto",
                "type": "url-test",
                "proxies": members,
                "url": "http://www.gstatic.com/generate_204",
                "interval": 300,
            },
            {
                "name": "Fallback",
                "type": "fallback",
                "proxies": members,
                "url": "http://www.gstatic.com/generate_204",
                "interval": 300,
            },
        ],
        "rules": rules,
    });

    Ok(serde_yaml::to_string(&doc)?)
}

static SUBSCRIPTION: LazyLock<String> = LazyLock::new(|| {
    crate::ok_or_fail(build_subscription_yaml(), "serialize subscription config")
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
