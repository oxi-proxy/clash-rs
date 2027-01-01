use async_trait::async_trait;
use futures::future::BoxFuture;
use std::net::SocketAddr;

/// A bound listener. Dropping it closes the listener.
pub struct Serving<'a> {
    /// The address really bound, which the caller reports.
    pub local_addr: SocketAddr,
    pub task: BoxFuture<'a, std::io::Result<()>>,
}

impl<'a> Serving<'a> {
    pub fn new(
        local_addr: SocketAddr,
        task: impl Future<Output = std::io::Result<()>> + Send + 'a,
    ) -> Self {
        Self {
            local_addr,
            task: Box::pin(task),
        }
    }
}

#[async_trait]
pub trait InboundHandlerTrait: Sync + Send {
    /// support tcp or not
    fn handle_tcp(&self) -> bool;
    /// support udp or not
    fn handle_udp(&self) -> bool;
    /// Binds the listener. Nothing is served until the task is polled.
    async fn listen_tcp(&self) -> std::io::Result<Serving<'_>>;
    async fn listen_udp(&self) -> std::io::Result<Serving<'_>>;
    /// Waits until the ports can be bound again, once the listeners are
    /// dropped. For protocols whose connections share the listening socket.
    async fn released(&self) {}
}
