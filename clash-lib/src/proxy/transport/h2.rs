use async_trait::async_trait;
use bytes::Bytes;
use futures::{Sink, Stream, ready};
use h2::{RecvStream, SendStream};
use http::Request;
use rand::seq::IndexedRandom;
use std::{
    collections::HashMap,
    io,
    pin::Pin,
    task::{Context, Poll},
};
use tracing::error;

use super::{
    Transport, h2_io_error,
    message_io::{Duplex, MAX_WRITE, MessageIo},
};
use crate::proxy::AnyStream;

pub struct Client {
    pub hosts: Vec<String>,
    pub headers: HashMap<String, String>,
    pub method: http::Method,
    pub path: http::uri::PathAndQuery,
}

impl Client {
    pub fn new(
        hosts: Vec<String>,
        headers: HashMap<String, String>,
        method: http::Method,
        path: http::uri::PathAndQuery,
    ) -> Self {
        Self {
            hosts,
            headers,
            method,
            path,
        }
    }

    fn req(&self) -> std::io::Result<Request<()>> {
        let host = self.hosts.choose(&mut rand::rng()).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "h2 has no host")
        })?;
        let uri = {
            http::Uri::builder()
                .scheme("https")
                .authority(host.as_str())
                .path_and_query(self.path.clone())
                .build()
                .map_err(|e| {
                    std::io::Error::new(std::io::ErrorKind::InvalidData, e)
                })?
        };
        let mut request = Request::builder()
            .uri(uri)
            .method(self.method.clone())
            .version(http::Version::HTTP_2);
        for (k, v) in self.headers.iter() {
            if k != "Host" {
                request = request.header(k, v);
            }
        }

        request
            .body(())
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))
    }
}

/// Initial HTTP/2 flow-control windows (credits, not eager allocations).
/// RFC 7540's 64 KiB default caps a single stream at ~5 Mbps at 100 ms RTT.
#[cfg(any(target_os = "ios", target_os = "tvos"))]
const H2_INITIAL_STREAM_WINDOW: u32 = 1024 * 1024;
#[cfg(not(any(target_os = "ios", target_os = "tvos")))]
const H2_INITIAL_STREAM_WINDOW: u32 = 8 * 1024 * 1024;

#[cfg(any(target_os = "ios", target_os = "tvos"))]
const H2_INITIAL_CONN_WINDOW: u32 = 2 * 1024 * 1024;
#[cfg(not(any(target_os = "ios", target_os = "tvos")))]
const H2_INITIAL_CONN_WINDOW: u32 = 16 * 1024 * 1024;

#[async_trait]
impl Transport for Client {
    async fn proxy_stream(&self, stream: AnyStream) -> std::io::Result<AnyStream> {
        let (mut client, h2) = h2::client::Builder::new()
            .initial_window_size(H2_INITIAL_STREAM_WINDOW)
            .initial_connection_window_size(H2_INITIAL_CONN_WINDOW)
            .enable_push(false)
            .handshake(stream)
            .await
            .map_err(h2_io_error)?;
        let req = self.req()?;
        let (resp, send_stream) =
            client.send_request(req, false).map_err(h2_io_error)?;
        tokio::spawn(async move {
            if let Err(e) = h2.await {
                error!("h2 error: {}", e);
            }
        });

        let recv_stream = resp.await.map_err(h2_io_error)?.into_body();

        Ok(Box::new(Http2Stream::new(recv_stream, send_stream)))
    }
}

pub type Http2Stream = MessageIo<Duplex<H2Recv, H2Sink>>;

impl Http2Stream {
    pub fn new(recv: RecvStream, send: SendStream<Bytes>) -> Self {
        MessageIo::wrap(Duplex {
            read: H2Recv(recv),
            write: H2Sink::new(send),
        })
    }
}

/// DATA frames of an h2 body as a stream; a reset is an error, not EOF.
#[derive(Debug)]
pub struct H2Recv(pub RecvStream);

impl Stream for H2Recv {
    type Item = io::Result<Bytes>;

    fn poll_next(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Self::Item>> {
        let recv = &mut self.0;
        Poll::Ready(match ready!(recv.poll_data(cx)) {
            Some(Ok(data)) => {
                // Released on receipt so a slow reader doesn't stall the
                // window.
                Some(
                    recv.flow_control()
                        .release_capacity(data.len())
                        .map(|_| data)
                        .map_err(|e| {
                            io::Error::new(io::ErrorKind::ConnectionReset, e)
                        }),
                )
            }
            Some(Err(e)) => {
                Some(Err(io::Error::new(io::ErrorKind::ConnectionReset, e)))
            }
            None => None,
        })
    }
}

/// Sends messages on an h2 stream, at most one message ahead of the peer's
/// flow-control window; closing sends END_STREAM.
#[derive(Debug)]
pub struct H2Sink {
    send: SendStream<Bytes>,
    closed: bool,
}

impl H2Sink {
    pub fn new(send: SendStream<Bytes>) -> Self {
        Self {
            send,
            closed: false,
        }
    }
}

fn broken_pipe(e: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> io::Error {
    io::Error::new(io::ErrorKind::BrokenPipe, e)
}

impl Sink<Bytes> for H2Sink {
    type Error = io::Error;

    fn poll_ready(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        if self.closed {
            return Poll::Ready(Err(broken_pipe("h2 stream already closed")));
        }
        // `capacity()` excludes data h2 still buffers, so a positive value
        // means everything sent so far fits the window.
        loop {
            self.send.reserve_capacity(MAX_WRITE);
            if self.send.capacity() > 0 {
                return Poll::Ready(Ok(()));
            }
            match ready!(self.send.poll_capacity(cx)) {
                Some(Ok(_)) => {}
                Some(Err(e)) => return Poll::Ready(Err(broken_pipe(e))),
                None => return Poll::Ready(Err(broken_pipe("h2 stream closed"))),
            }
        }
    }

    fn start_send(mut self: Pin<&mut Self>, item: Bytes) -> io::Result<()> {
        if item.is_empty() {
            return Ok(());
        }
        // h2 splits it into DATA frames as the window allows.
        self.send.send_data(item, false).map_err(broken_pipe)
    }

    fn poll_flush(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_close(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        // An empty END_STREAM frame needs no window.
        if !self.closed {
            self.send
                .send_data(Bytes::new(), true)
                .map_err(broken_pipe)?;
            self.closed = true;
        }
        Poll::Ready(Ok(()))
    }
}

#[cfg(test)]
mod tests {
    use anyhow::Context as _;
    use std::time::Duration;
    use tokio_test::assert_ok;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    #[test]
    fn a_request_that_cannot_be_built_is_an_error() -> anyhow::Result<()> {
        let client = |hosts, value: &str| -> anyhow::Result<Client> {
            Ok(Client::new(
                hosts,
                [("X-Test".to_owned(), value.to_owned())].into(),
                http::Method::GET,
                "/".try_into()?,
            ))
        };
        let host = vec!["example.com".to_owned()];
        assert!(client(host.clone(), "ok")?.req().is_ok());
        assert!(client(host, "line\nbreak")?.req().is_err());
        assert!(client(vec![], "ok")?.req().is_err());
        Ok(())
    }

    /// A client `Http2Stream` talking to an in-memory h2 server. Returns the
    /// client stream and the server's request body and response sender.
    async fn pair() -> (Http2Stream, RecvStream, SendStream<Bytes>) {
        pair_with_window(65_535).await
    }

    async fn pair_with_window(
        window: u32,
    ) -> (Http2Stream, RecvStream, SendStream<Bytes>) {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let server = tokio::spawn(async move {
            let mut conn = assert_ok!(
                h2::server::Builder::new()
                    .initial_window_size(window)
                    .handshake(server_io)
                    .await
            );
            let (req, mut respond) = assert_ok!(assert_ok!(
                conn.accept()
                    .await
                    .ok_or("connection closed before request")
            ));
            let send =
                assert_ok!(respond.send_response(http::Response::new(()), false));
            tokio::spawn(async move { while conn.accept().await.is_some() {} });
            (req.into_body(), send)
        });

        let (mut client, conn) = assert_ok!(h2::client::handshake(client_io).await);
        tokio::spawn(conn);
        let req =
            assert_ok!(Request::builder().uri("https://example.com/").body(()));
        let (resp, send) = assert_ok!(client.send_request(req, false));
        let (server_body, server_send) = assert_ok!(server.await);
        let recv = assert_ok!(resp.await).into_body();
        (Http2Stream::new(recv, send), server_body, server_send)
    }

    #[tokio::test]
    async fn shutdown_sends_end_stream() -> anyhow::Result<()> {
        let (mut stream, mut server_body, _server_send) = pair().await;
        let got = tokio::time::timeout(Duration::from_secs(1), async {
            assert_ok!(stream.write_all(b"hello").await);
            assert_ok!(stream.shutdown().await);
            // Shutting down twice is harmless.
            assert_ok!(stream.shutdown().await);

            // The peer only sees the end of the body if END_STREAM was sent.
            let mut got = Vec::new();
            while let Some(chunk) = server_body.data().await {
                let chunk = assert_ok!(chunk);
                assert_ok!(server_body.flow_control().release_capacity(chunk.len()));
                got.extend_from_slice(&chunk);
            }
            got
        })
        .await
        .context("shutdown and END_STREAM must not hang")?;
        assert_eq!(got, b"hello");

        Ok(())
    }

    #[tokio::test]
    async fn empty_data_frames_are_not_eof() -> anyhow::Result<()> {
        let (mut stream, _server_body, mut server_send) = pair().await;
        server_send.send_data(Bytes::new(), false)?;
        server_send.send_data(Bytes::from_static(b"x"), false)?;
        server_send.send_data(Bytes::new(), true)?;

        let mut got = Vec::new();
        tokio::time::timeout(Duration::from_secs(1), stream.read_to_end(&mut got))
            .await??;
        assert_eq!(got, b"x");

        Ok(())
    }

    #[tokio::test]
    async fn reset_is_an_error_not_eof() -> anyhow::Result<()> {
        let (mut stream, _server_body, mut server_send) = pair().await;
        server_send.send_reset(h2::Reason::INTERNAL_ERROR);

        let mut got = Vec::new();
        let err = tokio_test::assert_err!(
            tokio::time::timeout(
                Duration::from_secs(1),
                stream.read_to_end(&mut got),
            )
            .await?
        );
        assert_eq!(err.kind(), io::ErrorKind::ConnectionReset);

        Ok(())
    }

    /// Writes run at most one message ahead of the peer's window, and all of
    /// it arrives once the peer reads.
    #[tokio::test]
    async fn large_write_follows_flow_control() -> anyhow::Result<()> {
        let (mut stream, mut server_body, _server_send) =
            pair_with_window(1024).await;
        let data: Vec<u8> = (0..1024 * 1024).map(|i| i as u8).collect();

        // Without a reader, writes stall after one message past the window.
        let mut off = 0;
        while let Ok(n) = tokio::time::timeout(
            Duration::from_millis(200),
            stream.write(&data[off..]),
        )
        .await
        {
            off += n?;
            assert!(off <= 1024 + MAX_WRITE, "wrote {off} bytes past the window");
        }
        assert!(off > 0);

        let reader = tokio::spawn(async move {
            let mut got = Vec::new();
            while let Some(chunk) = server_body.data().await {
                let chunk = assert_ok!(chunk);
                assert_ok!(server_body.flow_control().release_capacity(chunk.len()));
                got.extend_from_slice(&chunk);
            }
            got
        });
        tokio::time::timeout(Duration::from_secs(5), async {
            assert_ok!(stream.write_all(&data[off..]).await);
            assert_ok!(stream.shutdown().await);
        })
        .await?;
        assert_eq!(reader.await?, data);

        Ok(())
    }

    #[tokio::test]
    async fn write_after_reset_is_an_error() -> anyhow::Result<()> {
        let (mut stream, _server_body, mut server_send) = pair().await;
        server_send.send_reset(h2::Reason::CANCEL);
        let err = tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                if let Err(e) = stream.write_all(b"x").await {
                    return e;
                }
                tokio::task::yield_now().await;
            }
        })
        .await?;
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);

        Ok(())
    }

    #[tokio::test]
    async fn shutdown_after_reset_keeps_failing() -> anyhow::Result<()> {
        let (mut stream, _server_body, mut server_send) = pair().await;
        server_send.send_reset(h2::Reason::CANCEL);
        tokio::time::timeout(Duration::from_secs(1), async {
            while stream.write_all(b"x").await.is_ok() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .context("the reset reaches the client")?;
        assert!(stream.shutdown().await.is_err());
        assert!(stream.shutdown().await.is_err(), "a retry is no success");

        Ok(())
    }
}
