use super::DesugarAction;
use crate::config::def::Config;

pub(super) struct RoutingMarkToTunMark;

impl DesugarAction for RoutingMarkToTunMark {
    fn desugar(config: &mut Config) -> crate::Result<()> {
        if let Some(tun) = &mut config.tun {
            tun.so_mark = tun.so_mark.or(config.routing_mark);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::Context;

    #[test]
    fn inherits_routing_mark_only_for_an_existing_tun_without_a_mark()
    -> anyhow::Result<()> {
        let mut config = "routing-mark: 2097152".parse::<Config>()?;
        config.desugar()?;
        assert!(config.tun.is_none());
        for (fields, expected) in [
            ("", 2097152),
            ("so-mark: 0", 0),
            ("so-mark: 8388608", 8388608),
        ] {
            let mut config = format!("routing-mark: 2097152\ntun: {{{fields}}}")
                .parse::<Config>()?;
            config.desugar()?;
            assert_eq!(config.routing_mark, Some(2097152.into()));
            assert_eq!(
                config.tun.as_ref().context("missing tun")?.so_mark,
                Some(expected.into())
            );
            let runtime = crate::config::RuntimeConfig::try_from(config)?;
            assert_eq!(runtime.tun.so_mark, Some(expected.into()));
        }
        Ok(())
    }
}
