//! TUN devices, platform routing policies and packet forwarding.

mod device;
mod forward;
mod network_watch;
mod options;
mod routes;
#[cfg(windows)]
mod strict_route;
mod tun;

#[cfg(unix)]
pub use device::ExternalDevice;
pub use device::validate_device_id;
pub use forward::{HandlerFactory, TcpAction, TunHandler};
pub use network_watch::{
    BindingChange, LinkEvents, NetworkBindings, NetworkObserver,
};
#[cfg(windows)]
pub use options::AdapterDns;
#[cfg(any(windows, target_os = "linux"))]
pub use options::DnsRoutes;
pub use options::TunOptions;
pub use tun::{Tun, TunHost};
pub use watfaq_netstack::{NetStack, Packet, TcpStream, UdpPacket, UdpSocket};

/// Platform fixtures used by the host's configuration and routing tests.
#[cfg(any(windows, target_os = "linux"))]
#[doc(hidden)]
pub mod test_support {
    #[cfg(windows)]
    pub use crate::routes::windows::dns_server_v4;
    #[cfg(target_os = "linux")]
    pub use crate::routes::{maybe_add_routes, maybe_routes_clean_up};
    #[cfg(target_os = "linux")]
    pub use tun_rs::DeviceBuilder;
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error("invalid config: {0}")]
    InvalidConfig(String),
    #[error("operation error: {0}")]
    Operation(String),
}
