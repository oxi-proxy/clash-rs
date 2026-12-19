use std::{
    io,
    sync::{Arc, RwLock},
};

/// Keeps a socket the core sends with out of a VPN it serves, as Android's
/// `VpnService.protect(int)` does. It is called synchronously once the
/// socket's options are set and before it connects or sends, so it has to be
/// quick; an error fails that socket.
pub type SocketProtector =
    Arc<dyn Fn(&socket2::Socket) -> io::Result<()> + Send + Sync>;

static PROTECTOR: RwLock<Option<SocketProtector>> = RwLock::new(None);

/// Installs the protector every socket the core sends with is passed to,
/// TCP and UDP, DNS included, and returns the one it replaces. Not passed
/// are the sockets the core accepts connections on, nor those made for it by
/// the system resolver, Cronet (Naive) or Tailscale.
pub fn set_socket_protector(
    protector: Option<SocketProtector>,
) -> Option<SocketProtector> {
    // Poisoned only by a panic inside a protector: the new one still goes in.
    match PROTECTOR.write() {
        Ok(mut slot) => std::mem::replace(&mut *slot, protector),
        Err(poisoned) => std::mem::replace(&mut *poisoned.into_inner(), protector),
    }
}

pub(crate) fn protect(socket: &socket2::Socket) -> io::Result<()> {
    let protector = match PROTECTOR.read() {
        Ok(slot) => slot.clone(),
        Err(poisoned) => poisoned.into_inner().clone(),
    };
    protect_with(protector.as_ref(), socket)
}

fn protect_with(
    protector: Option<&SocketProtector>,
    socket: &socket2::Socket,
) -> io::Result<()> {
    match protector {
        Some(protector) => protector(socket),
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use crate::proxy::utils::{
        new_dual_stack_udp_socket, new_tcp_stream, new_udp_socket_blocking,
    };
    use std::{io, net::TcpListener, sync::Arc};

    use super::{SocketProtector, protect_with, set_socket_protector};

    /// Leaves every socket it sees reusable, so the test can tell it went
    /// through; a socket the core dials with is not otherwise.
    fn mark(socket: &socket2::Socket) -> io::Result<()> {
        socket.set_reuse_address(true)
    }

    /// Puts the protector back once the test is done with them.
    struct Restore(Option<SocketProtector>);

    impl Drop for Restore {
        fn drop(&mut self) {
            set_socket_protector(self.0.take());
        }
    }

    #[tokio::test]
    async fn sockets_reach_the_protector_before_they_send() -> io::Result<()> {
        let _restore = Restore(set_socket_protector(Some(Arc::new(mark))));
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let target = listener.local_addr()?;

        let tcp = new_tcp_stream(target, None, None).await?;
        let udp = new_udp_socket_blocking(None, None, None, Some(target))?;
        let dual_stack = new_dual_stack_udp_socket(None, None)?;

        assert!(
            socket2::SockRef::from(&tcp).reuse_address()?,
            "the TCP socket skipped the protector"
        );
        assert!(
            socket2::SockRef::from(&udp).reuse_address()?,
            "the UDP socket skipped the protector"
        );
        assert!(
            socket2::SockRef::from(&dual_stack).reuse_address()?,
            "the dual-stack UDP socket skipped the protector"
        );
        Ok(())
    }

    #[test]
    fn a_refusing_protector_fails_the_socket() -> io::Result<()> {
        let refusing: SocketProtector =
            Arc::new(|_| Err(io::Error::other("kept out")));
        let socket =
            socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::DGRAM, None)?;

        let result = protect_with(Some(&refusing), &socket);
        assert!(
            matches!(result, Err(ref error) if error.to_string() == "kept out"),
            "{result:?}"
        );
        protect_with(None, &socket)
    }
}
