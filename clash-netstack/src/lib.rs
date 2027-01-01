#[cfg(feature = "log")]
mod debug;
#[cfg(not(feature = "log"))]
mod debug {
    pub(crate) fn trace_ip_packet(_message: &str, _packet: &[u8]) {}
}
mod device;
mod kick;
mod log_shim;
mod packet;
mod ring_buffer;
mod stack;
mod tcp_close_state;
mod tcp_listener;
mod tcp_stream;
mod udp_socket;

pub use stack::{
    NetStack, NetStackOptions, Packet, StackSplitSink, StackSplitStream,
};
pub use tcp_listener::TcpListener;
pub use tcp_stream::TcpStream;
pub use udp_socket::{UdpPacket, UdpSocket};

/// A readable stream without a background network stack.
#[cfg(feature = "bench")]
pub fn buffered_stream(payload: &[u8]) -> TcpStream {
    use std::{net::SocketAddr, sync::Arc};
    let local_addr = SocketAddr::from(([127, 0, 0, 1], 1234));
    let remote_addr = SocketAddr::from(([192, 0, 2, 1], 443));
    let handle = Arc::new(tcp_listener::TcpStreamHandle::new(
        local_addr,
        remote_addr,
        payload.len() + 1,
    ));
    assert_eq!(handle.recv_buffer.enqueue_slice(payload), payload.len());
    TcpStream {
        local_addr,
        remote_addr,
        handle,
        stack_kick: Default::default(),
    }
}
