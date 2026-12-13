use std::collections::HashSet;
use tracing::warn;

use crate::config::{
    config::BindAddress,
    def::{self, Port},
    listener::{CommonInboundOpts, InboundOpts},
};

/// Combines the top-level config and config.listeners into a set of inbound
/// options.
pub(super) fn convert(
    raw: Option<Vec<InboundOpts>>,
    c: &def::Config,
) -> Result<HashSet<InboundOpts>, crate::Error> {
    let bind_address = if c.bind_address == BindAddress::default() && c.ipv6 {
        BindAddress::dual_stack()
    } else {
        c.bind_address
    };

    let mut all_inbounds = HashSet::new();
    for inbound in raw.unwrap_or_default() {
        if all_inbounds.contains(&inbound) {
            warn!("Duplicate inbound listener found: {:?}", inbound);
            continue;
        }
        all_inbounds.insert(inbound);
    }

    // Add short-handed top-level proxies to inbounds
    let mut add_shortcut =
        |port: Option<Port>,
         name: &str,
         build: fn(CommonInboundOpts) -> InboundOpts| {
            let Some(Port(port)) = port else { return };
            let inbound = |allow_lan| {
                build(CommonInboundOpts {
                    name: name.to_owned(),
                    listen: bind_address,
                    port,
                    allow_lan,
                    fw_mark: c.routing_mark,
                })
            };
            // The same listener with its own allow-lan takes precedence.
            if [None, Some(true), Some(false)]
                .into_iter()
                .any(|allow_lan| all_inbounds.contains(&inbound(allow_lan)))
            {
                warn!("Duplicate {name} inbound listener found: {port}");
            } else {
                all_inbounds.insert(inbound(None));
            }
        };
    add_shortcut(c.port, "HTTP-IN", |common_opts| InboundOpts::Http {
        common_opts,
    });
    add_shortcut(c.socks_port, "SOCKS-IN", |common_opts| InboundOpts::Socks {
        common_opts,
        udp: true,
    });
    add_shortcut(c.mixed_port, "MIXED-IN", |common_opts| InboundOpts::Mixed {
        common_opts,
        udp: true,
    });
    #[cfg(feature = "redir")]
    add_shortcut(c.redir_port, "REDIR-IN", |common_opts| InboundOpts::Redir {
        common_opts,
    });
    #[cfg(feature = "tproxy")]
    add_shortcut(c.tproxy_port, "TPROXY-IN", |common_opts| {
        InboundOpts::TProxy {
            common_opts,
            udp: true,
            dns_hijack: true,
        }
    });
    Ok(all_inbounds)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn listener_with_its_own_allow_lan_replaces_the_shortcut() -> anyhow::Result<()>
    {
        for allow_lan in ["", ", allow-lan: true", ", allow-lan: false"] {
            let c: def::Config = serde_yaml::from_str(&format!(
                "{{port: 7890, socks-port: 7891, bind-address: 0.0.0.0, listeners: \
                 [{{name: HTTP-IN, type: http, listen: 0.0.0.0, port: \
                 7890{allow_lan}}}]}}"
            ))?;
            let explicit = c.listeners.clone();
            let inbounds = convert(explicit.clone(), None, &c)?;
            assert_eq!(inbounds.len(), 2, "{allow_lan}");
            assert!(
                explicit
                    .into_iter()
                    .flatten()
                    .all(|l| inbounds.contains(&l))
            );
        }
        Ok(())
    }
}
