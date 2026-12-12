//! Platforms without a kernel routing/interface notification socket (such as
//! OpenHarmony, where unprivileged app sandboxes disallow `AF_NETLINK`).
//!
//! `EventSource` polls `network_interface::NetworkInterface::show()` and emits
//! a `LinkEvent` only when the set of candidate interfaces or their assigned
//! addresses changes.

#![cfg_attr(
    any(
        all(target_os = "linux", not(target_env = "ohos")),
        target_os = "macos",
        windows
    ),
    allow(dead_code)
)]

use std::{io, net::IpAddr, time::Duration};

use network_interface::NetworkInterfaceConfig;

use super::{LinkEvent, LinkEventKind};
use crate::app::net::OutboundInterface;

const POLL_INTERVAL: Duration = Duration::from_secs(2);

pub fn default_interface() -> Option<OutboundInterface> {
    None
}

pub fn carries_outbound(iface: &OutboundInterface) -> bool {
    !super::is_receiving_tun(iface.index)
}

pub fn route_interface(
    _: std::net::SocketAddr,
    _: socket2::Protocol,
    _: Option<u32>,
) -> io::Result<u32> {
    Err(io::ErrorKind::Unsupported.into())
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct InterfaceSnapshot {
    index: u32,
    name: String,
    addrs: Vec<IpAddr>,
}

fn snapshot_interfaces() -> io::Result<Vec<InterfaceSnapshot>> {
    let list = network_interface::NetworkInterface::show()
        .map_err(|e| io::Error::other(e.to_string()))?;

    let mut snapshots: Vec<InterfaceSnapshot> = list
        .into_iter()
        .filter(|iface| {
            !iface.name.contains("tun") && !super::is_receiving_tun(iface.index)
        })
        .map(|iface| {
            let mut addrs: Vec<IpAddr> =
                iface.addr.into_iter().map(|a| a.ip()).collect();
            addrs.sort_unstable();
            addrs.dedup();
            InterfaceSnapshot {
                index: iface.index,
                name: iface.name,
                addrs,
            }
        })
        .collect();

    snapshots
        .sort_unstable_by(|a, b| a.index.cmp(&b.index).then(a.name.cmp(&b.name)));
    Ok(snapshots)
}

fn diff_snapshots(
    prev: &[InterfaceSnapshot],
    curr: &[InterfaceSnapshot],
) -> Option<LinkEvent> {
    if prev == curr {
        return None;
    }

    let mut changed_index = None;
    let mut changed_kind = LinkEventKind::Address;
    let mut multiple = false;

    let mut record = |index: u32, kind: LinkEventKind| match changed_index {
        None => {
            changed_index = Some(index);
            changed_kind = kind;
        }
        Some(existing) if existing == index => {
            if kind == LinkEventKind::Link {
                changed_kind = LinkEventKind::Link;
            }
        }
        Some(_) => {
            multiple = true;
        }
    };

    for p in prev {
        match curr.iter().find(|c| c.index == p.index && c.name == p.name) {
            None => record(p.index, LinkEventKind::Link),
            Some(c) if c.addrs != p.addrs => {
                record(p.index, LinkEventKind::Address);
            }
            Some(_) => {}
        }
    }

    for c in curr {
        if !prev.iter().any(|p| p.index == c.index && p.name == c.name) {
            record(c.index, LinkEventKind::Link);
        }
    }

    if multiple {
        Some(LinkEvent {
            index: 0,
            kind: LinkEventKind::Route,
        })
    } else {
        changed_index.map(|index| LinkEvent {
            index,
            kind: changed_kind,
        })
    }
}

/// Polling fallback event source for platforms without kernel link
/// notifications.
pub struct EventSource {
    last: Vec<InterfaceSnapshot>,
}

impl EventSource {
    pub fn open() -> io::Result<Self> {
        Ok(Self {
            last: snapshot_interfaces()?,
        })
    }

    pub async fn next(&mut self) -> io::Result<LinkEvent> {
        loop {
            tokio::time::sleep(POLL_INTERVAL).await;
            let current = snapshot_interfaces()?;
            if let Some(event) = diff_snapshots(&self.last, &current) {
                self.last = current;
                return Ok(event);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn snap(index: u32, name: &str, ips: &[&str]) -> InterfaceSnapshot {
        let mut addrs: Vec<IpAddr> =
            ips.iter().map(|s| s.parse().unwrap()).collect();
        addrs.sort_unstable();
        InterfaceSnapshot {
            index,
            name: name.to_owned(),
            addrs,
        }
    }

    #[test]
    fn diff_snapshots_detects_link_address_and_handover_changes() {
        let wlan = snap(3, "wlan0", &["192.168.1.10"]);
        let cell = snap(5, "rmnet_data0", &["10.20.30.40"]);

        let only_wlan = std::slice::from_ref(&wlan);

        // Identical snapshots produce no spurious events.
        assert_eq!(diff_snapshots(only_wlan, only_wlan), None);

        // Address change on a single interface reports its index.
        let wlan_readdressed = snap(3, "wlan0", &["192.168.1.99"]);
        assert_eq!(
            diff_snapshots(only_wlan, std::slice::from_ref(&wlan_readdressed)),
            Some(LinkEvent {
                index: 3,
                kind: LinkEventKind::Address,
            })
        );

        // Single interface appearing or disappearing reports Link on its index.
        assert_eq!(
            diff_snapshots(only_wlan, &[wlan.clone(), cell.clone()]),
            Some(LinkEvent {
                index: 5,
                kind: LinkEventKind::Link,
            })
        );

        // Simultaneous Wi-Fi -> cellular handover reports a route-wide change.
        assert_eq!(
            diff_snapshots(&[wlan], &[cell]),
            Some(LinkEvent {
                index: 0,
                kind: LinkEventKind::Route,
            })
        );
    }
}
