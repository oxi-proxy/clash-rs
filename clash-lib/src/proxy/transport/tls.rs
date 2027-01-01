use async_trait::async_trait;
use futures::ready;
use std::{
    fmt, io,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::{
    Transport, VisionOptions,
    splice_tls::{SplicableTlsStream, record_reads},
};
use crate::{
    common::{
        tls::{
            DefaultTlsVerifier, build_tls_client_config, shared_proxy_client_config,
        },
        tls_fingerprint::ClientFingerprint,
    },
    proxy::AnyStream,
};

/// Bytes read before enabling read-ahead buffering on a TLS transport.
/// Short requests and idle keep-alives stay at zero extra allocation, while
/// bulk downloads upgrade to a 24 KiB buffer so rustls's 4 KiB `read_tls`
/// reads pull full 16 KiB TLS records in a single syscall.
const READ_AHEAD_UPGRADE_BYTES: usize = 32 * 1024;
const READ_AHEAD_CAPACITY: usize = 24 * 1024;

/// Read-side lazy read-ahead buffer with zero-overhead write passthrough.
pub(super) struct LazyReadAhead<S> {
    inner: S,
    buf: Box<[u8]>,
    pos: usize,
    cap: usize,
    bytes_read: usize,
}

impl<S> LazyReadAhead<S> {
    pub(super) fn new(inner: S) -> Self {
        Self {
            inner,
            buf: Box::default(),
            pos: 0,
            cap: 0,
            bytes_read: 0,
        }
    }
}

impl<S: fmt::Debug> fmt::Debug for LazyReadAhead<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LazyReadAhead")
            .field("inner", &self.inner)
            .finish()
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for LazyReadAhead<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if out.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let this = self.get_mut();
        if this.pos < this.cap {
            let n = (this.cap - this.pos).min(out.remaining());
            out.put_slice(&this.buf[this.pos..this.pos + n]);
            this.pos += n;
            return Poll::Ready(Ok(()));
        }

        if this.buf.is_empty() {
            if this.bytes_read < READ_AHEAD_UPGRADE_BYTES
                || out.remaining() >= READ_AHEAD_CAPACITY
            {
                let before = out.filled().len();
                ready!(Pin::new(&mut this.inner).poll_read(cx, out))?;
                let read = out.filled().len() - before;
                this.bytes_read = this.bytes_read.saturating_add(read);
                return Poll::Ready(Ok(()));
            }
            this.buf = vec![0u8; READ_AHEAD_CAPACITY].into_boxed_slice();
        }

        if out.remaining() >= this.buf.len() {
            return Pin::new(&mut this.inner).poll_read(cx, out);
        }

        let mut rb = ReadBuf::new(&mut this.buf);
        ready!(Pin::new(&mut this.inner).poll_read(cx, &mut rb))?;
        let n = rb.filled().len();
        if n == 0 {
            return Poll::Ready(Ok(()));
        }
        let take = n.min(out.remaining());
        out.put_slice(&this.buf[..take]);
        this.pos = take;
        this.cap = n;
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for LazyReadAhead<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}

impl<S: crate::proxy::ProxyStream> crate::proxy::ProxyStream for LazyReadAhead<S> {}

#[derive(Default)]
pub struct TLSOptions {
    pub skip_cert_verify: bool,
    pub sni: String,
    pub alpn: Vec<String>,
    /// File path or inline PEM client certificate for mTLS.
    /// Must be set together with `tls_key`.
    pub tls_cert: Option<String>,
    /// File path or inline PEM client private key for mTLS.
    /// Must be set together with `tls_cert`.
    pub tls_key: Option<String>,
    /// The browser whose ClientHello to imitate.
    pub client_fingerprint: Option<ClientFingerprint>,
    /// SHA-256 of the server's certificate. Replaces the other checks.
    pub fingerprint: Option<String>,
}

pub struct Client {
    pub sni: String,
    /// Cached connector built once at construction time.
    /// Sharing this across connections enables TLS session resumption
    /// (both TLS 1.2 session IDs/tickets and TLS 1.3 PSK resumption),
    /// which saves a full round-trip on every subsequent connection to the
    /// same proxy server.
    connector: tokio_rustls::TlsConnector,
}

impl Client {
    pub fn new(opts: TLSOptions) -> io::Result<Self> {
        let alpn: Vec<Vec<u8>> =
            opts.alpn.into_iter().map(String::into_bytes).collect();
        let tls_config = if opts.tls_cert.is_none()
            && opts.tls_key.is_none()
            && std::env::var_os("SSLKEYLOGFILE").is_none()
        {
            shared_proxy_client_config(
                opts.skip_cert_verify,
                opts.fingerprint,
                alpn,
                opts.client_fingerprint,
            )?
        } else {
            let verifier = Arc::new(DefaultTlsVerifier::new(
                opts.fingerprint,
                opts.skip_cert_verify,
            ));
            let mut tls_config = build_tls_client_config(
                verifier,
                opts.tls_cert.as_deref(),
                opts.tls_key.as_deref(),
                opts.client_fingerprint,
            )?;

            if !alpn.is_empty() {
                tls_config.alpn_protocols = alpn;
            }

            if std::env::var_os("SSLKEYLOGFILE").is_some() {
                tls_config.key_log = Arc::new(rustls::KeyLogFile::new());
            }
            Arc::new(tls_config)
        };

        let connector = tokio_rustls::TlsConnector::from(tls_config);

        Ok(Self {
            sni: opts.sni,
            connector,
        })
    }
}

#[async_trait]
impl Transport for Client {
    async fn proxy_stream(&self, stream: AnyStream) -> io::Result<AnyStream> {
        Ok(Box::new(self.connect(LazyReadAhead::new(stream)).await?))
    }

    /// Same handshake, but splice-capable for `xtls-rprx-vision`: an Xray
    /// server leaves the outer TLS layer for its downlink exactly as it does
    /// behind Reality, so the stream is handed out with a `VisionOptions`
    /// read flag (see `reality::Client::proxy_stream_spliced`).
    async fn proxy_stream_spliced(
        &self,
        stream: AnyStream,
    ) -> io::Result<(AnyStream, Option<VisionOptions>)> {
        let tls_stream = self.connect(record_reads(stream)).await?;
        let (splicable, opts) = SplicableTlsStream::new(tls_stream);
        Ok((Box::new(splicable), Some(opts)))
    }
}

impl Client {
    async fn connect<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        stream: S,
    ) -> io::Result<tokio_rustls::client::TlsStream<S>> {
        let dns_name =
            rustls::pki_types::ServerName::try_from(self.sni.as_str().to_owned())
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;

        self.connector.connect(dns_name, stream).await
    }
}

impl<S: crate::proxy::ProxyStream> crate::proxy::ProxyStream
    for tokio_rustls::client::TlsStream<S>
{
}
impl<S: crate::proxy::ProxyStream> crate::proxy::ProxyStream
    for tokio_rustls::server::TlsStream<S>
{
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        common::{
            tls::resolve_server_cert_and_key,
            utils::{encode_hex, sha256},
        },
        proxy::transport::Transport,
    };

    #[tokio::test]
    async fn fingerprint_pins_the_certificate() -> anyhow::Result<()> {
        crate::setup_default_crypto_provider();
        let (certs, key) = resolve_server_cert_and_key(None, None, "test")?;
        let pin = encode_hex(&sha256(&certs[0]));
        let server = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(certs, key)?;
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server));

        for (fingerprint, trusted) in [
            (Some(pin), true),
            (Some("00".repeat(32)), false),
            (None, false),
        ] {
            let client = Client::new(TLSOptions {
                sni: "localhost".to_owned(),
                fingerprint,
                ..Default::default()
            })?;
            let (near, far) = tokio::io::duplex(1 << 16);
            let (result, _) = tokio::join!(
                client.proxy_stream(Box::new(near)),
                acceptor.accept(far)
            );
            assert_eq!(result.is_ok(), trusted);
        }
        Ok(())
    }

    #[tokio::test]
    async fn lazy_read_ahead_activates_after_threshold_and_preserves_bytes()
    -> anyhow::Result<()> {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        struct CountingStream {
            inner: tokio::io::DuplexStream,
            reads: Arc<AtomicUsize>,
        }

        impl AsyncRead for CountingStream {
            fn poll_read(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                let res = Pin::new(&mut self.inner).poll_read(cx, buf);
                if matches!(res, Poll::Ready(Ok(()))) {
                    self.reads.fetch_add(1, Ordering::Relaxed);
                }
                res
            }
        }

        impl AsyncWrite for CountingStream {
            fn poll_write(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                Pin::new(&mut self.inner).poll_write(cx, buf)
            }

            fn poll_flush(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
            ) -> Poll<io::Result<()>> {
                Pin::new(&mut self.inner).poll_flush(cx)
            }

            fn poll_shutdown(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
            ) -> Poll<io::Result<()>> {
                Pin::new(&mut self.inner).poll_shutdown(cx)
            }
        }

        let total = 128 * 1024usize;
        let payload: Vec<u8> = (0..total).map(|i| (i % 251) as u8).collect();
        let (client, mut server) = tokio::io::duplex(256 * 1024);
        let reads = Arc::new(AtomicUsize::new(0));
        let mut wrapped = LazyReadAhead::new(CountingStream {
            inner: client,
            reads: reads.clone(),
        });

        let expected = payload.clone();
        let writer = tokio::spawn(async move {
            server.write_all(&expected).await?;
            server.shutdown().await?;
            Ok::<_, io::Error>(())
        });

        // Read in 4 KiB steps like rustls's deframer.
        let mut got = Vec::with_capacity(total);
        let mut chunk = [0u8; 4096];
        loop {
            let n = wrapped.read(&mut chunk).await?;
            if n == 0 {
                break;
            }
            got.extend_from_slice(&chunk[..n]);
        }
        writer.await??;

        assert_eq!(got, payload);
        // 32 KiB = 8 unbuffered 4 KiB reads, remaining 96 KiB = 4 reads of
        // 24 KiB + 1 EOF read = ~13 reads (far below 33 unbuffered reads).
        let total_reads = reads.load(Ordering::Relaxed);
        assert!(
            total_reads <= 18,
            "expected coalesced reads, got {total_reads}"
        );
        Ok(())
    }

    #[tokio::test]
    async fn lazy_read_ahead_forwards_vectored_writes() -> anyhow::Result<()> {
        use tokio::io::AsyncWriteExt;

        #[derive(Default)]
        struct VectoredSink {
            vectored: bool,
            written: Vec<u8>,
            vectored_calls: usize,
            single_calls: usize,
        }

        impl AsyncRead for VectoredSink {
            fn poll_read(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                _buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        impl AsyncWrite for VectoredSink {
            fn poll_write(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                self.single_calls += 1;
                self.written.extend_from_slice(buf);
                Poll::Ready(Ok(buf.len()))
            }

            fn poll_flush(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }

            fn poll_shutdown(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }

            fn poll_write_vectored(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                bufs: &[io::IoSlice<'_>],
            ) -> Poll<io::Result<usize>> {
                self.vectored_calls += 1;
                let mut total = 0;
                for slice in bufs {
                    self.written.extend_from_slice(slice);
                    total += slice.len();
                }
                Poll::Ready(Ok(total))
            }

            fn is_write_vectored(&self) -> bool {
                self.vectored
            }
        }

        let mut wrapped = LazyReadAhead::new(VectoredSink {
            vectored: true,
            ..Default::default()
        });
        assert!(wrapped.is_write_vectored());
        let slices = [io::IoSlice::new(b"hello "), io::IoSlice::new(b"world")];
        let n = wrapped.write_vectored(&slices).await?;
        assert_eq!(n, 11);
        assert_eq!(wrapped.inner.vectored_calls, 1);
        assert_eq!(wrapped.inner.single_calls, 0);
        assert_eq!(wrapped.inner.written, b"hello world");

        let non_vectored = LazyReadAhead::new(VectoredSink::default());
        assert!(!non_vectored.is_write_vectored());
        Ok(())
    }

    #[test]
    fn shared_proxy_client_config_reuses_identical_profiles() -> anyhow::Result<()> {
        crate::setup_default_crypto_provider();
        let a = shared_proxy_client_config(true, None, vec![b"h2".to_vec()], None)?;
        let b = shared_proxy_client_config(true, None, vec![b"h2".to_vec()], None)?;
        let c = shared_proxy_client_config(false, None, vec![b"h2".to_vec()], None)?;
        assert!(Arc::ptr_eq(&a, &b));
        assert!(!Arc::ptr_eq(&a, &c));
        Ok(())
    }
}
