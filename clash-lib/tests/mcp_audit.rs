//! audit_config and check_leaks against a running core.
#![cfg(test)]
#![cfg(feature = "mcp")]

use crate::common::{ClashInstance, alloc_ports, send_http_request};
use bytes::{Buf, Bytes};
use clash_lib::{Config, Options};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use std::path::PathBuf;
use tokio_test::assert_ok;

mod common;

const SECRET: &str = "clash-rs";

fn config(api: u16, http: u16, dns: &str) -> String {
    format!(
        r#"
port: {http}
external-controller: 127.0.0.1:{api}
secret: {SECRET}
mode: rule
dns:
  enable: true
{dns}
proxies:
  - {{name: s1, type: socks5, server: 127.0.0.1, port: 1, dialer-proxy: Dial}}
proxy-groups:
  - {{name: Sel, type: select, proxies: [DIRECT, s1]}}
  - {{name: Chain, type: relay, proxies: [s1]}}
  - {{name: Dial, type: select, proxies: [DIRECT, s1]}}
  - {{name: DChain, type: relay, proxies: [DIRECT]}}
  - {{name: LB, type: load-balance, proxies: [s1, DIRECT], url: "http://127.0.0.1:1/", interval: 300}}
  - {{name: UT, type: url-test, proxies: [s1, DIRECT], url: "http://127.0.0.1:1/", interval: 300}}
rules:
  - IP-CIDR,4.4.4.4/32,REJECT
  - NETWORK,UDP,Sel
  - DOMAIN-SUFFIX,EXAMPLE.com,DIRECT
  - DOMAIN,www.example.com,s1
  - IP-CIDR,10.0.0.0/8,DIRECT
  - MATCH,s1
"#
    )
}

async fn request(
    port: u16,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Value,
) -> String {
    let url = format!("http://127.0.0.1:{port}{path}");
    let mut req = hyper::Request::builder()
        .uri(&url)
        .method(method)
        .header("Authorization", format!("Bearer {SECRET}"))
        .header("Content-Type", "application/json");
    for (k, v) in headers {
        req = req.header(*k, *v);
    }
    let req = assert_ok!(
        req.body(http_body_util::Full::new(Bytes::from(body.to_string())))
    );
    let res = assert_ok!(send_http_request(assert_ok!(url.parse()), req).await);
    let mut s = String::new();
    assert_ok!(std::io::Read::read_to_string(
        &mut assert_ok!(res.collect().await).aggregate().reader(),
        &mut s,
    ));
    s
}

async fn tool(port: u16, name: &str, args: Value) -> Value {
    let body = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": name,
            "arguments": args,
            "_meta": {
                "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                "io.modelcontextprotocol/clientCapabilities": {}
            }
        }
    });
    let text = request(
        port,
        "POST",
        "/mcp",
        &[
            ("Accept", "application/json, text/event-stream"),
            ("MCP-Protocol-Version", "2026-07-28"),
            ("Mcp-Method", "tools/call"),
            ("Mcp-Name", name),
        ],
        body,
    )
    .await;
    // The reply may be framed as server-sent events.
    let start = assert_ok!(text.find('{').ok_or(&text));
    let end = assert_ok!(text.rfind('}').ok_or(&text));
    let rpc: Value =
        assert_ok!(serde_json::from_str(&text[start..=end]), "{}", &text);
    let out = assert_ok!(rpc["result"]["content"][0]["text"].as_str().ok_or(&text));
    assert_ok!(serde_json::from_str(out))
}

/// Routing through groups, a relay, REJECT and TCP.
const ROUTED_DNS: &str = r#"  respect-rules: true
  nameserver:
    - "udp://8.8.8.8#Sel"
    - "tcp://1.1.1.1"
    - "udp://9.9.9.9#Chain"
    - "udp://8.8.4.4#LB"
    - "udp://1.0.0.1#DChain"
    - "udp://8.8.8.5#UT"
  nameserver-policy:
    "example.com": "udp://4.4.4.4""#;

fn start(dns: &str) -> (ClashInstance, u16, u16) {
    let base = alloc_ports(3);
    let (api, http) = (base, base + 1);
    let clash = assert_ok!(
        ClashInstance::start(
            Options {
                config: Config::Str(config(api, http, dns)),
                // Has the geo databases, so startup does not download them.
                cwd: Some(
                    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                        .join("tests/data/config/client")
                        .to_string_lossy()
                        .into_owned(),
                ),
                rt: None,
                log_file: None,
                config_path: None,
            },
            vec![api, http],
        ),
        "start"
    );
    (clash, api, base + 2)
}

fn finding<'a>(v: &'a Value, id: &str) -> Option<&'a Value> {
    assert_ok!(v["findings"].as_array().ok_or("expected an array"))
        .iter()
        .find(|f| f["id"] == id)
}

#[tokio::test(flavor = "current_thread")]
async fn audit_and_leaks_follow_runtime_state() -> anyhow::Result<()> {
    use anyhow::Context as _;

    let (_clash, api, spare) = start(ROUTED_DNS);

    let audit = tool(api, "audit_config", json!({})).await;
    let shadow = finding(&audit, "shadowed-rule").context("shadowed-rule")?;
    assert_eq!(shadow["rules"], json!([3]), "{audit}");
    // Dial is only used as s1's dialer-proxy.
    if let Some(u) = finding(&audit, "unused-group") {
        assert!(
            !u["detail"]
                .as_str()
                .context("expected a string")?
                .contains("Dial"),
            "{u}"
        );
    }

    let leaks = tool(api, "check_leaks", json!({})).await;
    let plain = finding(&leaks, "plaintext-dns").context("plaintext-dns")?;
    let d = plain["detail"].as_str().context("expected a string")?;
    // Sel is on DIRECT. TCP skips the UDP rule and reaches MATCH (s1).
    assert!(d.contains("udp://8.8.8.8:53#Sel"), "{d}");
    assert!(!d.contains("1.1.1.1"), "tcp is routed to s1: {d}");
    assert!(!d.contains("9.9.9.9"), "relay through s1 is proxied: {d}");
    assert!(d.contains("1.0.0.1:53#DChain"), "DIRECT-only relay: {d}");
    assert!(!d.contains("8.8.8.5"), "url-test may pick either: {d}");
    let unverified =
        finding(&leaks, "plaintext-dns-unverified").context("unverified")?;
    assert!(
        unverified["detail"]
            .as_str()
            .context("expected a string")?
            .contains("8.8.8.5:53#UT"),
        "{unverified}"
    );
    let blocked = finding(&leaks, "dns-upstream-blocked").context("blocked")?;
    assert!(
        blocked["detail"]
            .as_str()
            .context("expected a string")?
            .contains("4.4.4.4")
    );
    assert!(
        finding(&leaks, "dns-resolve-before-proxy").is_some(),
        "{leaks}"
    );

    // Change the port: the audit keeps working while listeners restart.
    let res = request(api, "PATCH", "/configs", &[], json!({"port": spare})).await;
    assert!(!res.contains("failed"), "{res}");
    let audit = tool(api, "audit_config", json!({})).await;
    assert!(audit["findings"].is_array(), "{audit}");

    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn leak_probe_reports_each_check() {
    // Plain DNS: queries through dead proxies would hold up shutdown.
    let (_clash, api, _) = start("  nameserver: [\"udp://8.8.8.8\"]");
    // The live probe returns a result even when every check fails.
    let probed = tool(api, "check_leaks", json!({"probe": true, "via": "s1"})).await;
    assert_eq!(probed["probe"]["via"], "s1", "{probed}");
    assert!(probed["probe"]["proxied"]["error"].is_string(), "{probed}");
}
