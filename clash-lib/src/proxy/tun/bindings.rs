//! Refresh the shared outbound binding and upstream DNS connections.

use std::io;

use oxi_tun::{BindingChange, LinkEvents, NetworkBindings, NetworkObserver};
use tracing::{debug, info};

use crate::app::{
    dns::ThreadSafeDNSResolver,
    net::{InterfaceSelection, OutboundInterface, SharedOutboundInterface, sys},
};

impl LinkEvents for sys::EventSource {
    async fn next(&mut self) -> io::Result<u32> {
        let event = sys::EventSource::next(self).await?;
        debug!(
            "network change: {:?} on interface {}",
            event.kind, event.index
        );
        Ok(event.index)
    }
}

struct ResetDns(ThreadSafeDNSResolver);

impl NetworkObserver<OutboundInterface> for ResetDns {
    async fn observe(&mut self, _: &OutboundInterface) {
        self.0.reset_connections().await;
    }
}

struct Diagnostics;

impl NetworkObserver<OutboundInterface> for Diagnostics {
    async fn observe(&mut self, interface: &OutboundInterface) {
        info!("network changed on outbound interface {interface}");
    }
}

pub(crate) struct Bindings {
    iface: SharedOutboundInterface,
    /// What the dispatcher uses, published with `iface`.
    dispatch_iface: SharedOutboundInterface,
    selection: InterfaceSelection,
    resolver: ThreadSafeDNSResolver,
}

impl Bindings {
    pub(crate) fn new(
        iface: SharedOutboundInterface,
        dispatch_iface: SharedOutboundInterface,
        selection: InterfaceSelection,
        resolver: ThreadSafeDNSResolver,
    ) -> Self {
        Self {
            iface,
            dispatch_iface,
            selection,
            resolver,
        }
    }
}

impl NetworkBindings for Bindings {
    type Snapshot = OutboundInterface;
    type Source = sys::EventSource;

    fn observers(
        &self,
    ) -> (
        impl NetworkObserver<OutboundInterface>,
        impl NetworkObserver<OutboundInterface>,
    ) {
        (ResetDns(self.resolver.clone()), Diagnostics)
    }

    fn open(&mut self) -> io::Result<Self::Source> {
        if matches!(self.selection, InterfaceSelection::Disabled) {
            return Err(io::ErrorKind::Unsupported.into());
        }
        sys::EventSource::open()
    }

    async fn affects_outbound(&self, index: u32) -> bool {
        // Index 0: the interface is unknown, e.g. a `route change` request.
        index == 0
            || self
                .iface
                .read()
                .await
                .as_ref()
                .is_none_or(|iface| iface.index == index)
    }

    async fn refresh(&mut self, affected: bool) -> BindingChange<OutboundInterface> {
        let Some(next) = self.selection.resolve() else {
            return BindingChange::Missing;
        };
        let rebound = !self
            .iface
            .read()
            .await
            .as_ref()
            .is_some_and(|current| current.same_binding(&next));
        if !rebound && !affected {
            return BindingChange::Unchanged;
        }

        if rebound {
            // Same lock order as publishing at activation: the handle, then
            // the dispatcher's.
            let mut iface = self.iface.write().await;
            let mut dispatch_iface = self.dispatch_iface.write().await;
            *iface = Some(next.clone());
            *dispatch_iface = Some(next.clone());
            BindingChange::Rebound(next)
        } else {
            BindingChange::Reset(next)
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{sync::Arc, time::Duration};

    use anyhow::Context;
    #[cfg(not(target_os = "freebsd"))]
    use oxi_tun::TunHost;
    use tokio::{sync::RwLock, time::timeout};

    use super::*;
    use crate::config::internal::config::Interface;

    fn local_interface() -> anyhow::Result<OutboundInterface> {
        use network_interface::NetworkInterfaceConfig;
        Ok(network_interface::NetworkInterface::show()?
            .into_iter()
            .next()
            .context("no local interface")?
            .into())
    }

    fn stale(local: &OutboundInterface) -> OutboundInterface {
        OutboundInterface::Explicit(crate::app::net::InterfaceInfo {
            index: local.index + 100,
            ..crate::app::net::InterfaceInfo::clone(local)
        })
    }

    #[cfg(not(target_os = "freebsd"))]
    #[tokio::test]
    async fn disabled_hijacking_still_resets_the_runtime_resolver()
    -> anyhow::Result<()> {
        crate::setup_default_crypto_provider();
        let cwd = tempfile::tempdir()?;
        let mut cfg = crate::Config::Str(
            "dns: {enable: true, nameserver: [192.0.2.53]}\ntun: {enable: true, \
             dns-hijack: false}"
                .into(),
        )
        .try_parse()?;
        cfg.general.interface =
            Some(Interface::Name(local_interface()?.name.clone()));
        assert!(!cfg.tun.dns_interception.is_enabled());
        let runtime =
            crate::create_components(cwd.path().into(), "cache.db", cfg, None)
                .await?;
        let mut watch = runtime.tun_runner.host.network_changes();
        assert!(matches!(watch.selection, InterfaceSelection::Explicit(_)));
        assert!(Arc::ptr_eq(&watch.resolver, &runtime.dns_resolver));
        let BindingChange::Reset(snapshot) = watch.refresh(true).await else {
            anyhow::bail!("expected DNS refresh without a rebind");
        };
        let (mut dns, _) = watch.observers();
        timeout(Duration::from_secs(3), dns.observe(&snapshot)).await?;
        Ok(())
    }

    #[tokio::test]
    async fn publishes_both_bindings_before_returning_the_snapshot()
    -> anyhow::Result<()> {
        crate::setup_default_crypto_provider();
        let local = local_interface()?;
        let previous = stale(&local);
        let resolver = Arc::new(crate::app::dns::SystemResolver::new(false)?);
        let iface = Arc::new(RwLock::new(Some(previous.clone())));
        let dispatch = Arc::new(RwLock::new(Some(previous.clone())));
        let mut watch = Bindings::new(
            iface.clone(),
            dispatch.clone(),
            InterfaceSelection::Disabled,
            resolver,
        );
        let check = async {
            assert!(
                matches!(watch.open(), Err(e) if e.kind() == io::ErrorKind::Unsupported)
            );
            assert!(watch.affects_outbound(0).await);
            assert!(watch.affects_outbound(previous.index).await);
            assert!(!watch.affects_outbound(local.index).await);
            watch.selection = InterfaceSelection::Explicit(Interface::Name(
                "nonexistent-tun-outbound".into(),
            ));
            assert!(matches!(watch.refresh(true).await, BindingChange::Missing));
            for binding in [&iface, &dispatch] {
                assert!(
                    binding
                        .read()
                        .await
                        .as_ref()
                        .is_some_and(|i| i.same_binding(&previous))
                );
            }

            watch.selection =
                InterfaceSelection::Explicit(Interface::Name(local.name.clone()));
            // A cancelled refresh waiting for the second lock must leave
            // both snapshots intact.
            let guard = dispatch.read().await;
            assert!(futures::poll!(Box::pin(watch.refresh(false))).is_pending());
            assert!(
                iface
                    .read()
                    .await
                    .as_ref()
                    .is_some_and(|i| i.same_binding(&previous))
            );
            drop(guard);
            assert!(
                matches!(watch.refresh(false).await, BindingChange::Rebound(i) if i.same_binding(&local))
            );
            for binding in [&iface, &dispatch] {
                assert!(
                    matches!(&*binding.read().await, Some(OutboundInterface::Explicit(i)) if i.same_binding(&local))
                );
            }
            assert!(matches!(
                watch.refresh(false).await,
                BindingChange::Unchanged
            ));
            assert!(
                matches!(watch.refresh(true).await, BindingChange::Reset(i) if i.same_binding(&local))
            );
            anyhow::Ok(())
        };
        timeout(Duration::from_secs(3), check).await?
    }
}
