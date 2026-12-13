use async_trait::async_trait;
use std::{
    io,
    sync::{Arc, atomic::AtomicBool},
};

use super::{
    Transport, VisionOptions,
    splice_tls::{RecordChunkIo, SplicableTlsStream},
};
use crate::{
    common::{
        errors::map_io_error,
        tls::{DefaultTlsVerifier, build_tls_client_config},
    },
    proxy::AnyStream,
};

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
        let verifier =
            Arc::new(DefaultTlsVerifier::new(None, opts.skip_cert_verify));
        let mut tls_config = build_tls_client_config(
            verifier,
            opts.tls_cert.as_deref(),
            opts.tls_key.as_deref(),
        )?;

        tls_config.alpn_protocols =
            opts.alpn.into_iter().map(String::into_bytes).collect();

        if std::env::var("SSLKEYLOGFILE").is_ok() {
            tls_config.key_log = Arc::new(rustls::KeyLogFile::new());
        }

        let connector = tokio_rustls::TlsConnector::from(Arc::new(tls_config));

        Ok(Self {
            sni: opts.sni,
            connector,
        })
    }
}

#[async_trait]
impl Transport for Client {
    async fn proxy_stream(&self, stream: AnyStream) -> io::Result<AnyStream> {
        Ok(Box::new(self.connect(stream).await?))
    }

    /// Same handshake, but splice-capable for `xtls-rprx-vision`: an Xray
    /// server leaves the outer TLS layer for its downlink exactly as it does
    /// behind Reality, so the stream is handed out with a `VisionOptions`
    /// read flag (see `reality::Client::proxy_stream_spliced`).
    async fn proxy_stream_spliced(
        &self,
        stream: AnyStream,
    ) -> io::Result<(AnyStream, Option<VisionOptions>)> {
        let read_flag = Arc::new(AtomicBool::new(false));
        let chunked: AnyStream =
            Box::new(RecordChunkIo::new(stream, Arc::clone(&read_flag)));
        let tls_stream = self.connect(chunked).await?;
        let splicable = SplicableTlsStream::new(tls_stream, Arc::clone(&read_flag));
        let opts = VisionOptions { read_flag };
        Ok((Box::new(splicable), Some(opts)))
    }
}

impl Client {
    async fn connect(
        &self,
        stream: AnyStream,
    ) -> io::Result<tokio_rustls::client::TlsStream<AnyStream>> {
        let dns_name =
            rustls::pki_types::ServerName::try_from(self.sni.as_str().to_owned())
                .map_err(map_io_error)?;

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
