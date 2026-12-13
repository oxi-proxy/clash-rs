use super::DesugarAction;
use crate::config::def::Config;

pub(super) struct ProviderKeysToNames;

impl DesugarAction for ProviderKeysToNames {
    fn desugar(config: &mut Config) -> crate::Result<()> {
        // Provider names are skipped by serde. The map key is authoritative.
        if let Some(providers) = &mut config.proxy_provider {
            for (name, provider) in providers {
                provider.set_name(name.clone());
            }
        }
        if let Some(providers) = &mut config.inbound_provider {
            for (name, provider) in providers {
                provider.set_name(name.clone());
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{
        listener::InboundProviderDef, proxy::OutboundProxyProviderDef,
    };
    use anyhow::Context;

    #[test]
    fn map_keys_name_http_and_file_providers() -> anyhow::Result<()> {
        let mut config = r#"
proxy-providers:
  proxies: {type: http, url: 'https://example.org/proxies'}
  local: {type: file, path: proxies.yaml}
inbound-providers:
  listeners: {type: http, url: 'https://example.org/listeners'}
  static: {type: file, path: listeners.yaml}
"#
        .parse::<Config>()?;
        for _ in 0..2 {
            config.desugar()?;
            for (key, provider) in config
                .proxy_provider
                .as_ref()
                .context("missing proxy_provider")?
            {
                let name = match provider {
                    OutboundProxyProviderDef::Http(p) => &p.name,
                    OutboundProxyProviderDef::File(p) => &p.name,
                };
                assert_eq!(name, key);
            }
            for (key, provider) in config
                .inbound_provider
                .as_ref()
                .context("missing inbound_provider")?
            {
                let name = match provider {
                    InboundProviderDef::Http(p) => &p.name,
                    InboundProviderDef::File(p) => &p.name,
                };
                assert_eq!(name, key);
            }
        }
        Ok(())
    }
}
