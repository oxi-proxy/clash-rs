use tracing::warn;

const DEFAULT_ALPN: [&str; 2] = ["h2", "http/1.1"];
const DEFAULT_WS_ALPN: [&str; 1] = ["http/1.1"];

use crate::{
    Error,
    config::internal::proxy::OutboundTrojan,
    proxy::{
        HandlerCommonOptions,
        converters::utils::{Network, build_transport},
        transport::{TlsClient, TransportLayer},
        trojan::{Handler, HandlerOptions},
    },
};

impl TryFrom<OutboundTrojan> for Handler {
    type Error = crate::Error;

    fn try_from(value: OutboundTrojan) -> Result<Self, Self::Error> {
        (&value).try_into()
    }
}

impl TryFrom<&OutboundTrojan> for Handler {
    type Error = crate::Error;

    fn try_from(s: &OutboundTrojan) -> Result<Self, Self::Error> {
        let skip_cert_verify = s.skip_cert_verify.unwrap_or_default();
        if skip_cert_verify {
            warn!(
                "skipping TLS cert verification for {}",
                s.common_opts.server
            );
        }

        let h = Handler::new(HandlerOptions {
            name: s.common_opts.name.to_owned(),
            common_opts: HandlerCommonOptions {
                connector: s.common_opts.connect_via.clone(),
                ..Default::default()
            },
            server: s.common_opts.server.to_owned(),
            port: s.common_opts.port,
            password: s.password.clone(),
            udp: s.udp.unwrap_or_default(),
            tls: {
                let client = TlsClient::new(
                    skip_cert_verify,
                    s.sni
                        .as_ref()
                        .map(|x| x.to_owned())
                        .unwrap_or(s.common_opts.server.to_owned()),
                    s.alpn.clone().or(Some({
                        let network = s.network.as_deref();
                        let alpn: &[&str] = if let Some("ws") = network {
                            &DEFAULT_WS_ALPN
                        } else {
                            &DEFAULT_ALPN
                        };

                        alpn.iter()
                            .copied()
                            .map(|x| x.to_owned())
                            .collect::<Vec<String>>()
                    })),
                    None,
                    s.tls_cert.as_deref(),
                    s.tls_key.as_deref(),
                )?;
                Some(TransportLayer::Tls(client))
            },
            transport: match s.network.as_deref() {
                Some(x) if !matches!(x, "tcp" | "ws" | "grpc") => {
                    return Err(Error::InvalidConfig(format!(
                        "unsupported trojan network: {x}"
                    )));
                }
                kind => build_transport(
                    Network {
                        kind,
                        sni: s.sni.as_ref(),
                        ws: s.ws_opts.as_ref(),
                        grpc: s.grpc_opts.as_ref(),
                        ..Default::default()
                    },
                    &s.common_opts,
                )?,
            },
        });
        Ok(h)
    }
}
