use std::{
    borrow::Cow,
    collections::HashMap,
    net::IpAddr,
    sync::{Arc, atomic::Ordering},
};

use axum::{
    Json, Router,
    extract::{Query, State},
    response::IntoResponse,
    routing::get,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::app::{api::AppState, dispatcher::StatisticsManager};

pub fn routes() -> Router<Arc<AppState>> {
    Router::new().route("/", get(handle))
}

// ---------------------------------------------------------------------------
// Query params
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
pub struct FlowQuery {
    /// Maximum number of flow records to return (default 20).
    pub top: Option<usize>,
    /// Field to group by (currently only "dst_host" is supported, kept for
    /// forward compatibility).
    #[allow(dead_code)]
    pub group_by: Option<String>,
    /// Whether to include recently-closed connections (default true).
    pub include_closed: Option<bool>,
    /// WebSocket polling interval in seconds (default 5, min 1).
    #[allow(dead_code)]
    pub interval: Option<u64>,
}

// ---------------------------------------------------------------------------
// Output types
// ---------------------------------------------------------------------------

#[derive(Serialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct FlowRecord {
    pub dst_host: String,
    pub dst_port: u16,
    pub protocol: &'static str,
    pub src_ips: Vec<IpAddr>,
    /// Each source with the inbound it came through, e.g. 127.0.0.1 via "HTTP"
    /// and 198.19.0.2 via "TUN".
    pub sources: Vec<FlowSource>,
    pub conn_count: usize,
    pub active_count: usize,
    pub closed_count: usize,
    pub upload_total: u64,
    pub download_total: u64,
    pub bytes_total: u64,
    pub rule: String,
    pub rule_payload: String,
    pub chains: Vec<String>,
    /// ISO 3166-1 alpha-2 country code from country mmdb.
    pub country: Option<String>,
    /// ASN org name from ASN mmdb.
    pub asn: Option<String>,
    pub last_seen: DateTime<Utc>,
}

#[derive(Serialize, Clone, PartialEq, Eq)]
pub struct FlowSource {
    pub ip: IpAddr,
    /// Session type the connection arrived through ("HTTP", "HTTP-CONNECT",
    /// "SOCKS5", "TUN", ...).
    pub inbound: &'static str,
}

// ---------------------------------------------------------------------------
// Aggregation key
// ---------------------------------------------------------------------------

#[derive(Hash, PartialEq, Eq)]
struct FlowKey<'a> {
    dst_host: Cow<'a, str>,
    dst_port: u16,
    protocol: &'static str,
}

// ---------------------------------------------------------------------------
// Per-key accumulator
// ---------------------------------------------------------------------------

/// Data of one connection, passed into `Acc::apply`.
struct ConnEntry<'a> {
    source: FlowSource,
    upload: u64,
    download: u64,
    rule: &'a str,
    rule_payload: &'a str,
    chains: &'a [String],
    country: Option<&'a str>,
    asn: Option<&'a str>,
    start_time: DateTime<Utc>,
    is_active: bool,
}

#[derive(Default)]
struct Acc<'a> {
    src_ips: Vec<IpAddr>,
    sources: Vec<FlowSource>,
    active_count: usize,
    closed_count: usize,
    upload_total: u64,
    download_total: u64,
    rule: &'a str,
    rule_payload: &'a str,
    chains: &'a [String],
    country: Option<&'a str>,
    asn: Option<&'a str>,
    last_seen: DateTime<Utc>,
}

impl<'a> Acc<'a> {
    fn apply(&mut self, entry: ConnEntry<'a>) {
        if !self.src_ips.contains(&entry.source.ip) {
            self.src_ips.push(entry.source.ip);
        }
        if !self.sources.contains(&entry.source) {
            self.sources.push(entry.source);
        }
        if entry.is_active {
            self.active_count += 1;
        } else {
            self.closed_count += 1;
        }
        self.upload_total += entry.upload;
        self.download_total += entry.download;
        // Keep the payload paired with its rule even when the first rule (e.g.
        // MATCH) has no payload and later connections match a process path.
        if self.rule.is_empty() {
            self.rule = entry.rule;
            self.rule_payload = entry.rule_payload;
        }
        if self.chains.is_empty() {
            self.chains = entry.chains;
        }
        self.country = self.country.or(entry.country);
        self.asn = self.asn.or(entry.asn);
        self.last_seen = self.last_seen.max(entry.start_time);
    }

    fn bytes_total(&self) -> u64 {
        self.upload_total + self.download_total
    }
}

// ---------------------------------------------------------------------------
// Core aggregation logic
// ---------------------------------------------------------------------------

pub(crate) async fn build_flow_records(
    mgr: &StatisticsManager,
    top: usize,
    include_closed: bool,
) -> Vec<FlowRecord> {
    let active = mgr.active_connections_snapshot();
    let closed = if include_closed {
        mgr.closed_flows_snapshot()
    } else {
        Vec::new()
    };
    let mut map: HashMap<FlowKey, Acc> = HashMap::new();
    for info in &active {
        let sess = &info.session_holder;
        let key = FlowKey {
            dst_host: sess.destination.host_str(),
            dst_port: sess.destination.port(),
            protocol: sess.network.name(),
        };
        map.entry(key).or_default().apply(ConnEntry {
            source: FlowSource {
                ip: sess.source.ip(),
                inbound: sess.typ.name(),
            },
            upload: info.upload_total.load(Ordering::Relaxed),
            download: info.download_total.load(Ordering::Relaxed),
            rule: &info.rule,
            rule_payload: &info.rule_payload,
            chains: &info.proxy_chain,
            country: sess.country.as_deref(),
            asn: sess.asn.as_deref(),
            start_time: info.start_time,
            is_active: true,
        });
    }
    for info in &closed {
        let key = FlowKey {
            dst_host: info.host.as_str().into(),
            dst_port: info.destination_port,
            protocol: info.network,
        };
        map.entry(key).or_default().apply(ConnEntry {
            source: FlowSource {
                ip: info.source_ip,
                inbound: info.inbound,
            },
            upload: info.upload_total,
            download: info.download_total,
            rule: &info.rule,
            rule_payload: &info.rule_payload,
            chains: &info.proxy_chain,
            country: info.country.as_deref(),
            asn: info.asn.as_deref(),
            start_time: info.start_time,
            is_active: false,
        });
    }

    let mut flows: Vec<_> = map.into_iter().collect();
    flows.sort_by_key(|(_, acc)| std::cmp::Reverse(acc.bytes_total()));
    flows.truncate(top);
    flows
        .into_iter()
        .map(|(key, acc)| FlowRecord {
            bytes_total: acc.bytes_total(),
            dst_host: key.dst_host.into_owned(),
            dst_port: key.dst_port,
            protocol: key.protocol,
            src_ips: acc.src_ips,
            sources: acc.sources,
            conn_count: acc.active_count + acc.closed_count,
            active_count: acc.active_count,
            closed_count: acc.closed_count,
            upload_total: acc.upload_total,
            download_total: acc.download_total,
            rule: acc.rule.to_owned(),
            rule_payload: acc.rule_payload.to_owned(),
            chains: acc.chains.to_vec(),
            country: acc.country.map(str::to_owned),
            asn: acc.asn.map(str::to_owned),
            last_seen: acc.last_seen,
        })
        .collect()
}

// ---------------------------------------------------------------------------
// HTTP handler
// ---------------------------------------------------------------------------

pub async fn handle(
    State(state): State<Arc<AppState>>,
    Query(q): Query<FlowQuery>,
) -> impl IntoResponse {
    let top = q.top.unwrap_or(20).clamp(1, 500);
    let include_closed = q.include_closed.unwrap_or(true);

    let mgr = state.statistics_manager();
    let records = build_flow_records(&mgr, top, include_closed).await;
    Json(records).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        app::dispatcher::TrackerInfo,
        session::{Session, SocksAddr},
    };

    fn entry(ip: [u8; 4], inbound: &'static str) -> ConnEntry<'static> {
        ConnEntry {
            source: FlowSource {
                ip: ip.into(),
                inbound,
            },
            upload: 1,
            download: 2,
            rule: "",
            rule_payload: "",
            chains: &[],
            country: None,
            asn: None,
            start_time: Utc::now(),
            is_active: true,
        }
    }

    #[test]
    fn aggregated_payload_comes_from_the_selected_rule() {
        let mut acc = Acc::default();
        acc.apply(ConnEntry {
            rule: "Match",
            ..entry([127, 0, 0, 1], "HTTP")
        });
        acc.apply(ConnEntry {
            rule: "ProcessPath",
            rule_payload: "/bin/client",
            ..entry([127, 0, 0, 1], "HTTP")
        });
        assert_eq!(acc.rule, "Match");
        assert!(acc.rule_payload.is_empty());
    }

    #[test]
    fn sources_keep_each_ip_inbound_pair_once() {
        let mut acc = Acc::default();
        for (ip, inbound) in [
            ([127, 0, 0, 1], "HTTP"),
            ([127, 0, 0, 1], "HTTP"),
            ([127, 0, 0, 1], "SOCKS5"),
            ([198, 19, 0, 2], "TUN"),
        ] {
            acc.apply(entry(ip, inbound));
        }

        let ips = [[127, 0, 0, 1], [198, 19, 0, 2]].map(IpAddr::from);
        assert_eq!(acc.src_ips, ips);
        let pairs: Vec<_> = acc.sources.iter().map(|s| (s.ip, s.inbound)).collect();
        assert_eq!(
            pairs,
            [(ips[0], "HTTP"), (ips[0], "SOCKS5"), (ips[1], "TUN")]
        );
        assert_eq!(acc.active_count, 4);
    }

    #[tokio::test]
    async fn open_and_closed_connections_to_a_host_are_one_flow()
    -> anyhow::Result<()> {
        let mgr = StatisticsManager::new();
        let track = |host: &str, upload: u64| {
            let info = Arc::new(TrackerInfo {
                uuid: uuid::Uuid::new_v4(),
                upload_total: upload.into(),
                session_holder: Session {
                    destination: SocksAddr::Domain(host.into(), 443),
                    ..Default::default()
                },
                ..Default::default()
            });
            let (close, closed) = tokio::sync::oneshot::channel();
            mgr.track(info.clone(), close);
            (info.uuid, closed)
        };
        let (gone, _) = track("a.test", 2);
        let _open = [track("a.test", 3), track("b.test", 4)];
        mgr.untrack(gone);

        let flows = build_flow_records(&mgr, 1, true).await;
        let json = serde_json::to_value(&flows)?;
        assert_eq!(flows.len(), 1);
        for (key, value) in [
            ("dstHost", "a.test".into()),
            ("protocol", "tcp".into()),
            ("srcIps", serde_json::json!(["0.0.0.0"])),
            (
                "sources",
                serde_json::json!([{ "ip": "0.0.0.0", "inbound": "HTTP" }]),
            ),
            ("activeCount", 1.into()),
            ("closedCount", 1.into()),
            ("bytesTotal", 5.into()),
        ] {
            assert_eq!(json[0][key], value, "{key}");
        }
        Ok(())
    }
}
