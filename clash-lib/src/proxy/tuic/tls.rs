//! Client TLS for Wind, whose rustls fork has its own config types.
use std::{io, sync::Arc};

use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use wind_rustls::{
    ClientConfig, DigitallySignedStruct, Error, RootCertStore, SignatureScheme,
    client::danger::{
        HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier,
    },
    crypto::{CryptoProvider, aws_lc_rs},
    version::TLS13,
};

use crate::common::tls::{GLOBAL_ROOT_STORE, TlsConfigError, load_cert_and_key};

/// Same policy as [`crate::common::tls::build_tls_client_config`].
pub(super) fn client_config(
    skip_cert_verify: bool,
    tls_cert: Option<&str>,
    tls_key: Option<&str>,
) -> io::Result<ClientConfig> {
    let provider = Arc::new(aws_lc_rs::default_provider());
    let builder = ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&TLS13])
        .map_err(io::Error::other)?;
    let builder = if skip_cert_verify {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(SkipVerification(provider)))
    } else {
        builder.with_root_certificates(RootCertStore {
            roots: GLOBAL_ROOT_STORE.roots.clone(),
        })
    };
    match (tls_cert, tls_key) {
        (Some(cert), Some(key)) => {
            let (certs, private_key) = load_cert_and_key(cert, key)?;
            builder
                .with_client_auth_cert(certs, private_key)
                .map_err(io::Error::other)
        }
        (None, None) => Ok(builder.with_no_client_auth()),
        _ => Err(TlsConfigError::PartialClientCertificate.into()),
    }
}

#[derive(Debug)]
struct SkipVerification(Arc<CryptoProvider>);

impl ServerCertVerifier for SkipVerification {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}
