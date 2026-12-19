//! One event source follows the open device across stack generations.
//! Lost events force an inspection even if no more events arrive.

use std::{io, sync::Arc, time::Duration};

use tokio::{
    sync::watch,
    task::JoinSet,
    time::{Instant, sleep, sleep_until},
};
use tracing::warn;

/// How long the network must stay quiet before it is inspected.
const QUIET: Duration = Duration::from_secs(1);
/// The longest a burst of events can delay the inspection.
const SETTLE_LIMIT: Duration = Duration::from_secs(5);
/// Delays between attempts to open the event source again.
const REOPEN_FIRST: Duration = Duration::from_secs(1);
const REOPEN_MAX: Duration = Duration::from_secs(60);
/// Delays between inspections while no outbound interface is available.
const MISSING_FIRST: Duration = Duration::from_secs(1);
const MISSING_MAX: Duration = Duration::from_secs(30);

/// Cancel-safe notifications from the host's platform route monitor.
pub trait LinkEvents: Send + 'static {
    /// Return the affected interface index, or zero for an unknown index.
    fn next(&mut self) -> impl Future<Output = io::Result<u32>> + Send;
}

#[derive(Debug, PartialEq, Eq)]
pub enum BindingChange<S> {
    /// Keep the current binding and retry even without another event.
    Missing,
    Unchanged,
    /// The host requested a DNS reset without replacing the binding.
    Reset(S),
    /// The new binding is visible to the next handler.
    Rebound(S),
}

/// Receives the latest snapshot after each completed operation.
pub trait NetworkObserver<S>: Send + 'static {
    fn observe(&mut self, snapshot: &S) -> impl Future<Output = ()> + Send;
}

impl NetworkObserver<()> for () {
    async fn observe(&mut self, _: &()) {}
}

/// The host selects and publishes the outbound binding before returning
/// `Rebound`. Slow side effects must run separately from the refresh.
pub trait NetworkBindings: Send + Sync + 'static {
    type Source: LinkEvents;
    type Snapshot: Send + Sync + 'static;

    /// DNS and diagnostics run independently for the lifetime of the device.
    fn observers(
        &self,
    ) -> (
        impl NetworkObserver<Self::Snapshot>,
        impl NetworkObserver<Self::Snapshot>,
    );

    /// Return Unsupported when monitoring is disabled or unavailable.
    fn open(&mut self) -> io::Result<Self::Source>;
    fn affects_outbound(&self, index: u32) -> impl Future<Output = bool> + Send;
    fn refresh(
        &mut self,
        affected: bool,
    ) -> impl Future<Output = BindingChange<Self::Snapshot>> + Send;
}

/// Hosts with a fixed binding do not need a platform event source.
impl NetworkBindings for () {
    type Snapshot = ();
    type Source = std::convert::Infallible;

    fn observers(&self) -> (impl NetworkObserver<()>, impl NetworkObserver<()>) {
        ((), ())
    }

    fn open(&mut self) -> io::Result<Self::Source> {
        Err(io::ErrorKind::Unsupported.into())
    }

    async fn affects_outbound(&self, _: u32) -> bool {
        false
    }

    async fn refresh(&mut self, _: bool) -> BindingChange<()> {
        BindingChange::Unchanged
    }
}

impl LinkEvents for std::convert::Infallible {
    async fn next(&mut self) -> io::Result<u32> {
        match *self {}
    }
}

struct Subscriptions<S> {
    dns: watch::Sender<Option<Arc<S>>>,
    diagnostics: watch::Sender<Option<Arc<S>>>,
    tasks: JoinSet<()>,
}

impl<S: Send + Sync + 'static> Subscriptions<S> {
    fn new(
        dns: impl NetworkObserver<S>,
        diagnostics: impl NetworkObserver<S>,
    ) -> Self {
        let mut tasks = JoinSet::new();
        let (dns_tx, dns_rx) = watch::channel(None);
        let (diagnostics_tx, diagnostics_rx) = watch::channel(None);
        tasks.spawn(observe(dns, dns_rx));
        tasks.spawn(observe(diagnostics, diagnostics_rx));
        Self {
            dns: dns_tx,
            diagnostics: diagnostics_tx,
            tasks,
        }
    }

    fn publish(&self, snapshot: S) {
        let snapshot = Arc::new(snapshot);
        self.dns.send_replace(Some(snapshot.clone()));
        self.diagnostics.send_replace(Some(snapshot));
    }
}

async fn observe<S>(
    mut observer: impl NetworkObserver<S>,
    mut changes: watch::Receiver<Option<Arc<S>>>,
) {
    while changes.changed().await.is_ok() {
        // Release the watch read lock before entering host code.
        let snapshot = changes.borrow_and_update().clone();
        if let Some(snapshot) = snapshot {
            observer.observe(&snapshot).await;
        }
    }
}

pub(crate) struct NetworkWatch<B: NetworkBindings> {
    bindings: B,
    source: Option<B::Source>,
    subscriptions: Option<Subscriptions<B::Snapshot>>,
}

impl<B: NetworkBindings> NetworkWatch<B> {
    pub(crate) fn new(mut bindings: B) -> Self {
        let source = match bindings.open() {
            Ok(source) => Some(source),
            Err(e) => {
                if e.kind() != io::ErrorKind::Unsupported {
                    warn!("not following network changes: {e}");
                }
                None
            }
        };
        Self {
            bindings,
            source,
            subscriptions: None,
        }
    }

    pub(crate) async fn shutdown(&mut self) {
        if let Some(mut subscriptions) = self.subscriptions.take() {
            subscriptions.tasks.shutdown().await;
        }
    }

    pub(crate) async fn rebound(&mut self) {
        let mut inspect_now = false;
        loop {
            let Some(source) = &mut self.source else {
                return std::future::pending().await;
            };
            let subscriptions = self.subscriptions.get_or_insert_with(|| {
                let (dns, diagnostics) = self.bindings.observers();
                Subscriptions::new(dns, diagnostics)
            });
            let Err(e) = until_rebound(
                &mut self.bindings,
                source,
                subscriptions,
                inspect_now,
            )
            .await
            else {
                return;
            };
            warn!("network change events lost: {e}; listening again");
            self.source = None;
            let mut delay = REOPEN_FIRST;
            loop {
                sleep(delay).await;
                match self.bindings.open() {
                    Ok(source) => {
                        self.source = Some(source);
                        break;
                    }
                    Err(e) => {
                        warn!("failed to follow network changes again: {e}");
                        delay = (delay * 2).min(REOPEN_MAX);
                    }
                }
            }
            inspect_now = true;
        }
    }
}

/// Waits for network changes and handles them, until the outbound
/// interface was replaced. With `inspect_now`, the network is inspected
/// first, as though the outbound interface changed.
async fn until_rebound<B: NetworkBindings>(
    watch: &mut B,
    events: &mut B::Source,
    subscriptions: &Subscriptions<B::Snapshot>,
    inspect_now: bool,
) -> io::Result<()> {
    let mut retry = inspect_now.then_some(Duration::ZERO);
    loop {
        let event = match retry {
            Some(delay) => tokio::select! {
                event = events.next() => Some(event?),
                () = sleep(delay) => None,
            },
            None => Some(events.next().await?),
        };
        // A pending inspection is forced, whatever event comes first.
        let mut affected = retry.is_some();
        if let Some(event) = event {
            affected |= watch.affects_outbound(event).await;
            let limit = Instant::now() + SETTLE_LIMIT;
            let mut quiet = Instant::now() + QUIET;
            loop {
                tokio::select! {
                    biased;
                    () = sleep_until(quiet.min(limit)) => break,
                    event = events.next() => {
                        affected |= watch.affects_outbound(event?).await;
                        quiet = Instant::now() + QUIET;
                    }
                }
            }
        }
        retry = match watch.refresh(affected).await {
            BindingChange::Rebound(snapshot) => {
                subscriptions.publish(snapshot);
                return Ok(());
            }
            BindingChange::Reset(snapshot) => {
                subscriptions.publish(snapshot);
                None
            }
            BindingChange::Missing => {
                if retry.is_none_or(|d| d.is_zero()) {
                    warn!(
                        "no outbound interface available, keeping the current \
                         binding"
                    );
                }
                Some(retry.map_or(MISSING_FIRST, |d| {
                    (d * 2).clamp(MISSING_FIRST, MISSING_MAX)
                }))
            }
            BindingChange::Unchanged => None,
        };
    }
}

#[cfg(test)]
mod tests;
