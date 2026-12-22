//! Refresh the shared outbound binding and upstream DNS connections.

use std::{io, sync::Arc};

use oxi_tun::{BindingChange, LinkEvents, NetworkBindings};
use tokio::{sync::Mutex, task::JoinSet};
use tracing::{debug, info};

use crate::app::{
    dns::ThreadSafeDNSResolver,
    net::{InterfaceSelection, SharedOutboundInterface, sys},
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

pub(crate) trait ResetDns: Clone + Send + Sync + 'static {
    fn reset_connections(&self) -> impl Future<Output = ()> + Send;
}

impl ResetDns for ThreadSafeDNSResolver {
    async fn reset_connections(&self) {
        self.as_ref().reset_connections().await;
    }
}

#[derive(Clone)]
pub(crate) struct Bindings<R = ThreadSafeDNSResolver> {
    pub(super) iface: SharedOutboundInterface,
    /// What the dispatcher uses, published with `iface`.
    dispatch_iface: SharedOutboundInterface,
    selection: InterfaceSelection,
    pub(super) resolver: R,
    // A failed reload restores the same resolver with a new watch.
    resets: Arc<Mutex<JoinSet<()>>>,
}

impl<R: ResetDns> Bindings<R> {
    pub(crate) fn new(
        iface: SharedOutboundInterface,
        dispatch_iface: SharedOutboundInterface,
        selection: InterfaceSelection,
        resolver: R,
    ) -> Self {
        Self {
            iface,
            dispatch_iface,
            selection,
            resolver,
            resets: Default::default(),
        }
    }
}

impl<R: ResetDns> NetworkBindings for Bindings<R> {
    type Source = sys::EventSource;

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

    async fn refresh(&mut self, affected: bool) -> BindingChange {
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

        // Leave no cancellation point between publication and scheduling.
        let mut resets = self.resets.lock().await;
        if rebound {
            info!("network changed, outbound interface is now {next}");
            // Same lock order as publishing at activation: the handle, then
            // the dispatcher's.
            let mut iface = self.iface.write().await;
            let mut dispatch_iface = self.dispatch_iface.write().await;
            *iface = Some(next.clone());
            *dispatch_iface = Some(next);
        } else {
            info!("network changed on outbound interface {}", next.name);
        }

        // Resetting busy clients must not hold up the rebind.
        let resolver = self.resolver.clone();
        while resets.try_join_next().is_some() {}
        resets.spawn(async move {
            resolver.reset_connections().await;
        });

        if rebound {
            BindingChange::Rebound
        } else {
            BindingChange::Reset
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use anyhow::Context;
    #[cfg(not(target_os = "freebsd"))]
    use oxi_tun::TunHost;
    use tokio::{
        sync::{RwLock, mpsc},
        time::timeout,
    };
    use tokio_util::sync::CancellationToken;

    use super::*;
    use crate::{app::net::OutboundInterface, config::internal::config::Interface};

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
        assert_eq!(watch.refresh(true).await, BindingChange::Reset);
        // Suspend the watch before the reset gets a chance to run.
        drop(watch);
        let restored = runtime.tun_runner.host.network_changes();
        let mut resets = restored.resets.lock().await;
        timeout(Duration::from_secs(3), resets.join_next())
            .await?
            .context("suspending the watch lost the pending DNS reset")??;
        Ok(())
    }

    #[derive(Clone)]
    struct SlowReset(mpsc::UnboundedSender<CancellationToken>);

    impl ResetDns for SlowReset {
        async fn reset_connections(&self) {
            let released = CancellationToken::new();
            let _guard = released.clone().drop_guard();
            let _ = self.0.send(released);
            std::future::pending().await
        }
    }

    #[tokio::test]
    async fn slow_dns_resets_do_not_block_publication_or_survive_shutdown()
    -> anyhow::Result<()> {
        let local = local_interface()?;
        let previous = stale(&local);
        let (tx, mut rx) = mpsc::unbounded_channel();
        let iface = Arc::new(RwLock::new(Some(previous.clone())));
        let dispatch = Arc::new(RwLock::new(Some(previous.clone())));
        let mut watch = Bindings::new(
            iface.clone(),
            dispatch.clone(),
            InterfaceSelection::Disabled,
            SlowReset(tx),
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
            assert_eq!(watch.refresh(true).await, BindingChange::Missing);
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
            assert_eq!(watch.refresh(false).await, BindingChange::Rebound);
            for binding in [&iface, &dispatch] {
                assert!(
                    matches!(&*binding.read().await, Some(OutboundInterface::Explicit(i)) if i.same_binding(&local))
                );
            }
            let first = rx.recv().await.context("missing rebind reset")?;
            assert_eq!(watch.refresh(false).await, BindingChange::Unchanged);
            assert_eq!(watch.resets.lock().await.len(), 1);
            assert_eq!(watch.refresh(true).await, BindingChange::Reset);
            let second = rx.recv().await.context("missing flap reset")?;
            *iface.write().await = Some(previous);
            assert_eq!(watch.refresh(false).await, BindingChange::Rebound);
            let third = rx.recv().await.context("missing second rebind reset")?;
            assert!(!first.is_cancelled());
            assert!(!second.is_cancelled());
            drop(watch);
            first.cancelled().await;
            second.cancelled().await;
            third.cancelled().await;
            anyhow::Ok(())
        };
        timeout(Duration::from_secs(3), check).await?
    }
}
