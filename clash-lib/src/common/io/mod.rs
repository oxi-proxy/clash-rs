/// copy of https://github.com/eycorsican/leaf/blob/a77a1e497ae034f3a2a89c8628d5e7ebb2af47f0/leaf/src/common/io.rs
use std::time::Duration;

pub mod chunked;
mod copy;
#[cfg(all(target_os = "linux", feature = "zero_copy"))]
mod splice;
#[cfg(all(target_os = "linux", feature = "zero_copy"))]
pub use splice::zero_copy_bidirectional;

pub use copy::copy_buf_bidirectional_with_timeout;

use crate::{
    app::dispatcher::Tracked,
    proxy::{AnyStream, ProxyStream},
};

#[derive(Debug)]
pub enum CopyBidirectionalError {
    LeftClosed(std::io::Error),
    RightClosed(std::io::Error),
    Other(std::io::Error),
}

impl std::fmt::Display for CopyBidirectionalError {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self {
            CopyBidirectionalError::LeftClosed(e) => {
                write!(f, "left side closed with error: {e}")
            }
            CopyBidirectionalError::RightClosed(e) => {
                write!(f, "right side closed with error: {e}")
            }
            CopyBidirectionalError::Other(e) => {
                write!(f, "error: {e}")
            }
        }
    }
}

impl std::error::Error for CopyBidirectionalError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            CopyBidirectionalError::LeftClosed(e) => Some(e),
            CopyBidirectionalError::RightClosed(e) => Some(e),
            CopyBidirectionalError::Other(e) => Some(e),
        }
    }
}

impl From<std::io::Error> for CopyBidirectionalError {
    fn from(e: std::io::Error) -> Self {
        CopyBidirectionalError::Other(e)
    }
}

pub async fn copy_bidirectional(
    mut a: Box<dyn ProxyStream>,
    mut b: Tracked<AnyStream>,
    size: usize,
    a_to_b_timeout_duration: Duration,
    b_to_a_timeout_duration: Duration,
) -> Result<(u64, u64), CopyBidirectionalError> {
    // zero copy is only available on linux
    #[cfg(all(target_os = "linux", feature = "zero_copy"))]
    {
        // splice when both ends are raw TcpStreams: a socks5/http listener on
        // one side, a direct outbound on the other
        if a.underlying_socket().is_some()
            && let Some(b) = b.splice_parts()
            && let Some(a) = a.underlying_socket()
        {
            tracing::trace!("using zero copy for bidirectional copy");
            return tokio::select! {
                biased;
                // the wrapper's close-notify is not polled on this path
                _ = b.closed => Err(CopyBidirectionalError::Other(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "connection closed",
                ))),
                res = zero_copy_bidirectional(
                    a,
                    b.socket,
                    b.download,
                    b.upload,
                    a_to_b_timeout_duration,
                    b_to_a_timeout_duration,
                ) => res,
            };
        }
        copy_buf_bidirectional_with_timeout(
            &mut a,
            &mut b,
            size,
            a_to_b_timeout_duration,
            b_to_a_timeout_duration,
        )
        .await
    }
    #[cfg(not(all(target_os = "linux", feature = "zero_copy")))]
    {
        copy_buf_bidirectional_with_timeout(
            &mut a,
            &mut b,
            size,
            a_to_b_timeout_duration,
            b_to_a_timeout_duration,
        )
        .await
    }
}

#[cfg(all(test, target_os = "linux", feature = "zero_copy"))]
mod tests {
    use std::time::Duration;

    use tokio::net::{TcpListener, TcpStream};

    use super::*;
    use crate::{
        app::dispatcher::StatisticsManager as Manager, proxy::Connected,
        session::Session,
    };

    async fn tcp_pair() -> (TcpStream, TcpStream) {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let c = TcpStream::connect(l.local_addr().unwrap()).await.unwrap();
        let (s, _) = l.accept().await.unwrap();
        (c, s)
    }

    #[tokio::test]
    async fn splice_ends_on_manager_close() {
        let (_client, a) = tcp_pair().await;
        let (b, _server) = tcp_pair().await;
        let manager = Manager::new();
        let b = Connected::new(Box::new(b) as AnyStream, "test");
        let b = Tracked::new(b, manager.clone(), Session::default(), None);
        let id = b.info().uuid;

        let copy = tokio::spawn(copy_bidirectional(
            Box::new(a),
            b,
            4096,
            Duration::from_secs(10),
            Duration::from_secs(10),
        ));
        tokio::time::sleep(Duration::from_millis(50)).await;
        manager.close(id).await;

        let res = tokio::time::timeout(Duration::from_secs(5), copy)
            .await
            .expect("spliced connection ignored close")
            .unwrap();
        assert!(
            matches!(&res, Err(CopyBidirectionalError::Other(e)) if e.kind() == std::io::ErrorKind::BrokenPipe),
            "{res:?}"
        );
    }
}
