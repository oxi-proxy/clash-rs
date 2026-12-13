use super::DesugarAction;
use crate::config::def::{Config, DNSListen};

pub(super) struct DnsListenToMultiple;

impl DesugarAction for DnsListenToMultiple {
    fn desugar(config: &mut Config) -> crate::Result<()> {
        if let Some(listen) = config.dns.listen.take() {
            config.dns.listen = Some(DNSListen::Multiple(listen.into_multiple()));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::dns;

    #[test]
    fn scalar_listen_only_enables_udp() -> anyhow::Result<()> {
        let mut config = "dns: {listen: '127.0.0.1:5353'}".parse::<Config>()?;
        let direct = dns::Config::try_from(&config)?;
        config.desugar()?;
        let Some(DNSListen::Multiple(listen)) = &config.dns.listen else {
            anyhow::bail!("expected expanded DNS listener");
        };
        assert_eq!(listen.udp.as_deref(), Some("127.0.0.1:5353"));
        assert!(listen.tcp.is_none());
        let runtime = crate::config::RuntimeConfig::try_from(config)?;
        assert_eq!(runtime.dns.listen.udp, direct.listen.udp);
        assert!(runtime.dns.listen.tcp.is_none());
        Ok(())
    }

    #[test]
    fn preserves_explicit_and_absent_listeners() -> anyhow::Result<()> {
        for yaml in [
            "{}",
            "dns: {listen: {tcp: '127.0.0.1:5353', dot: {addr: '127.0.0.1:853'}}}",
        ] {
            let mut config = yaml.parse::<Config>()?;
            let original = config.dns.listen.clone();
            config.desugar()?;
            assert_eq!(config.dns.listen, original);
        }
        Ok(())
    }
}
