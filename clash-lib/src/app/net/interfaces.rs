use getifaddrs::{Address, InterfaceFlags, NetworkAddress};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(Debug)]
pub(crate) enum Addr {
    V4(NetworkAddress<Ipv4Addr>),
    V6(NetworkAddress<Ipv6Addr>),
}

impl Addr {
    pub(crate) fn ip(&self) -> IpAddr {
        match self {
            Self::V4(v4) => v4.address.into(),
            Self::V6(v6) => v6.address.into(),
        }
    }
}

pub(crate) struct NetworkInterface {
    pub name: String,
    pub index: u32,
    pub addr: Vec<Addr>,
    pub mac_addr: Option<String>,
}

impl NetworkInterface {
    pub(crate) fn show() -> std::io::Result<Vec<Self>> {
        let mut interfaces = std::collections::BTreeMap::new();
        for item in getifaddrs::getifaddrs()? {
            let Some(index) = item.index else { continue };
            let interface = interfaces.entry(index).or_insert_with(|| Self {
                #[cfg(windows)]
                name: if item.description.is_empty() {
                    item.name
                } else {
                    item.description
                },
                #[cfg(not(windows))]
                name: item.name,
                index,
                addr: Vec::new(),
                mac_addr: None,
            });
            let broadcast = item.flags.contains(InterfaceFlags::BROADCAST);
            match item.address {
                Address::Mac([a, b, c, d, e, f]) => {
                    interface.mac_addr = Some(format!(
                        "{a:02x}:{b:02x}:{c:02x}:{d:02x}:{e:02x}:{f:02x}"
                    ))
                }
                Address::V4(mut v4) => {
                    // On point-to-point links the associated address is the
                    // peer.
                    if !broadcast {
                        v4.associated_address = None;
                    }
                    interface.addr.push(Addr::V4(v4));
                }
                Address::V6(mut v6) => {
                    v6.associated_address = None;
                    interface.addr.push(Addr::V6(v6));
                }
            }
        }
        Ok(interfaces.into_values().collect())
    }
}
