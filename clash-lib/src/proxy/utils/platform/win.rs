use socket2::{Domain, Socket, Type};
use std::{io, os::windows::io::AsRawSocket};
use windows::Win32::Networking::WinSock::{
    IP_MULTICAST_IF, IP_UNICAST_IF, IPPROTO_IP, IPPROTO_IPV6, IPV6_MULTICAST_IF,
    IPV6_UNICAST_IF, SOCKET, WSAGetLastError, setsockopt,
};

use crate::app::net::OutboundInterface;
use tracing::error;

pub(crate) fn must_bind_socket_on_interface(
    socket: &Socket,
    iface: &OutboundInterface,
    family: Domain,
) -> io::Result<()> {
    // Winsock rejects IPV6_UNICAST_IF with WSAEINVAL when the interface has no
    // IPv6 address. Return AddrNotAvailable for v6-only sockets so Happy
    // Eyeballs can fall back to IPv4, and bind IPv4 directly for dual-stack
    // sockets. Loopback is excluded because InterfaceInfo filters its
    // addresses.
    if family == Domain::IPV6 && iface.addr_v6.is_none() && iface.addr_v4.is_some() {
        if socket.only_v6()? {
            return Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                format!("interface {} has no IPv6 address", iface.name),
            ));
        }
        return bind_family(socket, Domain::IPV4, iface.index);
    }
    bind_family(socket, family, iface.index)?;
    if family == Domain::IPV6
        && !socket.only_v6()?
        && let Err(x) = bind_family(socket, Domain::IPV4, iface.index)
    {
        tracing::warn!(
            "try bind dualstack socket on interface failed, it's ipv6 only:{x}"
        );
    }
    Ok(())
}

fn bind_family(socket: &Socket, family: Domain, idx: u32) -> io::Result<()> {
    let handle = SOCKET(socket.as_raw_socket() as usize);
    let udp = socket.r#type()? == Type::DGRAM;
    // Winsock expects IPv4 indices in network byte order and IPv6 indices in
    // host byte order.
    let (level, unicast, multicast, index) = match family {
        Domain::IPV4 => (
            IPPROTO_IP,
            IP_UNICAST_IF,
            IP_MULTICAST_IF,
            idx.to_be_bytes(),
        ),
        Domain::IPV6 => (
            IPPROTO_IPV6,
            IPV6_UNICAST_IF,
            IPV6_MULTICAST_IF,
            idx.to_ne_bytes(),
        ),
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "unsupported socket family",
            ));
        }
    };
    let bind = |option| {
        let rc = unsafe { setsockopt(handle, level.0, option, Some(&index)) };
        if rc != 0 {
            let err = io::Error::from_raw_os_error(unsafe { WSAGetLastError() }.0);
            error!("bind socket to interface failed: {err}");
            return Err(err);
        }
        Ok(())
    };
    bind(unicast)?;
    if udp {
        bind(multicast)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::net::InterfaceInfo;
    use anyhow::Context as _;
    use network_interface::{NetworkInterface, NetworkInterfaceConfig};
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    #[tracing_test::traced_test]
    fn bind_ipv6_socket_to_interface() -> anyhow::Result<()> {
        let iface: OutboundInterface = NetworkInterface::show()?
            .into_iter()
            .find(|iface| {
                iface
                    .addr
                    .iter()
                    .any(|addr| addr.ip() == Ipv6Addr::LOCALHOST)
            })
            .context("IPv6 loopback interface")?
            .into();
        for only_v6 in [true, false] {
            let socket = Socket::new(Domain::IPV6, Type::DGRAM, None)?;
            socket.set_only_v6(only_v6)?;
            must_bind_socket_on_interface(&socket, &iface, Domain::IPV6)?;
            assert_eq!(socket.multicast_if_v6()?, iface.index);
            if !only_v6 {
                let bound = socket.multicast_if_v4()?;
                socket.set_multicast_if_v4(&iface.index.into())?;
                assert_eq!(bound, socket.multicast_if_v4()?);
            }
        }
        assert!(!logs_contain("bind socket to interface failed"));
        Ok(())
    }

    #[test]
    #[tracing_test::traced_test]
    fn ipv6_bind_rejects_ipv4_only_interface_without_setsockopt()
    -> anyhow::Result<()> {
        let iface: OutboundInterface = NetworkInterface::show()?
            .into_iter()
            .find(|iface| {
                iface
                    .addr
                    .iter()
                    .any(|addr| addr.ip() == Ipv4Addr::LOCALHOST)
            })
            .context("IPv4 loopback interface not found")?
            .into();
        let ipv4_only = OutboundInterface::Detected(InterfaceInfo {
            name: iface.name.clone(),
            addr_v4: Some(Ipv4Addr::LOCALHOST),
            netmask_v4: iface.netmask_v4,
            broadcast_v4: iface.broadcast_v4,
            addr_v6: None,
            netmask_v6: None,
            broadcast_v6: None,
            index: iface.index,
            mac_addr: iface.mac_addr.clone(),
        });

        let v6_socket = Socket::new(Domain::IPV6, Type::DGRAM, None)?;
        v6_socket.set_only_v6(true)?;
        let err = tokio_test::assert_err!(
            must_bind_socket_on_interface(&v6_socket, &ipv4_only, Domain::IPV6),
            "IPv6 bind on an IPv4-only interface must fail early"
        );
        assert_eq!(err.kind(), io::ErrorKind::AddrNotAvailable);
        assert!(err.to_string().contains("has no IPv6 address"));

        let dual_socket = Socket::new(Domain::IPV6, Type::DGRAM, None)?;
        dual_socket.set_only_v6(false)?;
        must_bind_socket_on_interface(&dual_socket, &ipv4_only, Domain::IPV6)?;
        let bound = dual_socket.multicast_if_v4()?;
        dual_socket.set_multicast_if_v4(&ipv4_only.index.into())?;
        assert_eq!(bound, dual_socket.multicast_if_v4()?);

        let v4_socket = Socket::new(Domain::IPV4, Type::DGRAM, None)?;
        must_bind_socket_on_interface(&v4_socket, &ipv4_only, Domain::IPV4)?;
        assert!(!logs_contain("bind socket to interface failed"));
        Ok(())
    }
}
