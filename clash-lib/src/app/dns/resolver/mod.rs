mod enhanced;

#[cfg(all(target_feature = "crt-static", target_env = "gnu"))]
#[path = "system_static_crt.rs"]
mod system;

#[cfg(not(all(target_feature = "crt-static", target_env = "gnu")))]
#[path = "system.rs"]
mod system;

use std::sync::Arc;

pub use enhanced::EnhancedResolver;
pub use system::SystemResolver;

use super::{Config, ThreadSafeDNSResolver};
use crate::{
    Error,
    app::{net::SharedOutboundInterface, profile::ThreadSafeCacheFile},
    dns::{RuleDispatch, filters::PendingMmdb},
    proxy::utils::OutboundHandlerRegistry,
};

pub(crate) async fn new(
    cfg: Config,
    store: Option<ThreadSafeCacheFile>,
    mmdb: Option<PendingMmdb>,
    outbounds: &OutboundHandlerRegistry,
    rule_dispatch: Option<Arc<RuleDispatch>>,
    interface: Option<SharedOutboundInterface>,
    events: crate::app::events::EventPublisher,
) -> Result<ThreadSafeDNSResolver, Error> {
    Ok(if cfg.enable {
        match store {
            Some(store) => Arc::new(
                EnhancedResolver::new(
                    cfg,
                    store,
                    mmdb,
                    outbounds,
                    rule_dispatch,
                    interface,
                    Some(events),
                )
                .await,
            ),
            _ => {
                return Err(Error::InvalidConfig(
                    "enhanced resolver requires cache store".into(),
                ));
            }
        }
    } else {
        Arc::new(SystemResolver::new(cfg.ipv6)?)
    })
}
