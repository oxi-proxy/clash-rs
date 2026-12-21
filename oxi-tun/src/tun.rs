//! Single-device lifecycle. A cancelled stop leaves the join handles in
//! the state so the next start or stop can finish waiting for them.

#[cfg(unix)]
use crate::device::ExternalDevice;
use crate::{
    Error, HandlerFactory, NetworkChanges, TunOptions, device::open_device,
    forward::run,
};
#[cfg(windows)]
use crate::{device::Opened, strict_route::Policy};
use tokio_util::sync::CancellationToken;
use tracing::{debug, error, info};

/// Registration stays active through route cleanup. Each forwarding task
/// subscribes to network changes once, across all stack generations.
pub trait TunHost: HandlerFactory + Clone {
    type Registration: Send + 'static;
    type Network: NetworkChanges;

    fn register(&self, index: u32) -> Self::Registration;
    fn network_changes(&self) -> Self::Network;
}

struct ForwardingTask<G> {
    cancel: CancellationToken,
    /// The device was created by this process, so closing it removes it.
    created: bool,
    /// Kept until its routes are gone.
    receiving: Option<G>,
    task: tokio::task::JoinHandle<Result<(), Error>>,
}

enum TunState<G> {
    Disabled,
    Stopped,
    #[cfg(windows)]
    InstallingPolicy {
        opened: Opened<G>,
        task: tokio::task::JoinHandle<std::io::Result<Policy>>,
    },
    Forwarding(ForwardingTask<G>),
    Stopping(ForwardingTask<G>),
    CleaningUp(tokio::task::JoinHandle<bool>),
}

impl<G: Send + 'static> TunState<G> {
    async fn stop(&mut self, cfg: &TunOptions) {
        #[cfg(windows)]
        if let Some((opened, policy)) = self.finish_policy().await {
            drop(policy);
            self.discard_opened(cfg, opened);
        }
        *self = match std::mem::replace(self, Self::Stopped) {
            Self::Forwarding(task) => {
                task.cancel.cancel();
                Self::Stopping(task)
            }
            state => state,
        };
        if let Self::Stopping(ForwardingTask {
            task,
            created,
            receiving,
            ..
        }) = self
        {
            let created = *created;
            if let Err(e) = task.await {
                error!("TUN task failed: {e}");
            }
            let receiving = receiving.take();
            self.begin_cleanup(cfg, created, receiving);
        }
        if let Self::CleaningUp(cleanup) = self {
            match cleanup.await {
                Ok(true) => {}
                Ok(false) => {
                    debug!("TUN device {} still pending removal", cfg.device_id);
                }
                Err(e) => error!("TUN cleanup task failed: {e}"),
            }
            *self = Self::Stopped;
        }
    }

    #[cfg(windows)]
    async fn finish_policy(
        &mut self,
    ) -> Option<(Opened<G>, std::io::Result<Policy>)> {
        let Self::InstallingPolicy { task, .. } = self else {
            return None;
        };
        // Wait without taking the task or device out of the state. A retry or
        // stop can join the same installation if this caller is cancelled.
        let policy = task
            .await
            .map_err(std::io::Error::other)
            .and_then(|result| result);
        let Self::InstallingPolicy { opened, .. } =
            std::mem::replace(self, Self::Stopped)
        else {
            unreachable!("installing policy completed while holding the state lock");
        };
        Some((opened, policy))
    }

    #[cfg(windows)]
    fn discard_opened(&mut self, cfg: &TunOptions, opened: Opened<G>) {
        // No forwarding task has started, so there are no device I/O workers.
        drop(opened.device);
        if opened.created {
            self.begin_cleanup(cfg, opened.created, opened.receiving);
        }
    }

    fn begin_cleanup(
        &mut self,
        cfg: &TunOptions,
        created: bool,
        receiving: Option<G>,
    ) {
        #[cfg(not(windows))]
        let _ = created;
        #[cfg(windows)]
        let pending = if created {
            crate::device::mark_pending_removal(cfg)
        } else {
            None
        };
        // Keep the task in the state so another start or stop still waits if
        // this caller is cancelled while cleanup runs.
        let cfg = cfg.clone();
        *self = Self::CleaningUp(tokio::task::spawn_blocking(move || {
            if let Err(e) = crate::routes::maybe_routes_clean_up(&cfg) {
                error!("failed to clean up routes: {e}");
            }
            // Opening the same name before Wintun removes it would reuse the
            // dying adapter.
            #[cfg(windows)]
            let removed = !created || crate::device::wait_until_removed(&cfg);
            #[cfg(not(windows))]
            let removed = true;
            #[cfg(windows)]
            if removed && let Some(pending) = pending {
                crate::device::clear_pending_removal(&pending);
            }
            drop(receiving);
            removed
        }));
    }
}

/// One TUN instance. Call `stop` to join forwarding and clean up routes.
pub struct Tun<H: TunHost> {
    cfg: TunOptions,
    host: H,
    state: tokio::sync::Mutex<TunState<H::Registration>>,
    #[cfg(unix)]
    retained_fd: std::sync::OnceLock<ExternalDevice>,
}

impl<H: TunHost> Tun<H> {
    pub fn new(cfg: TunOptions, host: H) -> Self {
        let state = if cfg.enable {
            TunState::Stopped
        } else {
            TunState::Disabled
        };
        Self {
            cfg,
            host,
            state: tokio::sync::Mutex::new(state),
            #[cfg(unix)]
            retained_fd: Default::default(),
        }
    }

    pub async fn start(&self) -> Result<(), Error> {
        self.start_inner(
            #[cfg(unix)]
            None,
        )
        .await
    }

    /// A stopped instance keeps its external descriptor for restarts and
    /// handoff.
    #[cfg(unix)]
    pub fn external_device(&self) -> Option<&ExternalDevice> {
        self.retained_fd.get()
    }

    /// Reuse a suspended instance's device only if its fd matches the
    /// configuration.
    #[cfg(unix)]
    pub async fn start_with_device(
        &self,
        device: &ExternalDevice,
    ) -> Result<(), Error> {
        self.start_inner(Some(device)).await
    }

    async fn start_inner(
        &self,
        #[cfg(unix)] previous_fd: Option<&ExternalDevice>,
    ) -> Result<(), Error> {
        let mut state = self.state.lock().await;
        match &*state {
            TunState::Disabled => return Ok(()),
            TunState::Forwarding(task) if !task.task.is_finished() => {
                return Ok(());
            }
            TunState::Forwarding(_)
            | TunState::Stopping(_)
            | TunState::CleaningUp(_) => {
                state.stop(&self.cfg).await;
            }
            #[cfg(windows)]
            TunState::InstallingPolicy { .. } => {}
            TunState::Stopped => {}
        }
        #[cfg(windows)]
        let (opened, policy) = self.prepare_windows(&mut state).await?;
        #[cfg(not(windows))]
        let opened = open_device(
            |index| self.host.register(index),
            &self.cfg,
            #[cfg(unix)]
            &self.retained_fd,
            #[cfg(unix)]
            previous_fd,
        )
        .await
        .inspect_err(log_init_error)?;
        if let Some(requested) = &self.cfg.stack {
            info!("tun.stack={requested}: using native Rust stack (smoltcp)");
        }
        let cancel = CancellationToken::new();
        let network = self.host.network_changes();
        let runner = run(opened.device, self.host.clone(), network, cancel.clone());
        #[cfg(windows)]
        let runner = async move {
            // This task owns the dynamic WFP session. Windows removes the
            // filters when forwarding exits, including on error, or when the
            // process exits. A new forwarding task installs its own policy.
            let _policy = policy;
            runner.await
        };
        let task = tokio::spawn(runner);
        *state = TunState::Forwarding(ForwardingTask {
            cancel,
            created: opened.created,
            receiving: opened.receiving,
            task,
        });
        Ok(())
    }

    #[cfg(windows)]
    async fn prepare_windows(
        &self,
        state: &mut TunState<H::Registration>,
    ) -> Result<(Opened<H::Registration>, Option<Policy>), Error> {
        if !matches!(state, TunState::InstallingPolicy { .. }) {
            let opened = open_device(|index| self.host.register(index), &self.cfg)
                .await
                .inspect_err(log_init_error)?;
            if !self.cfg.strict_route {
                return Ok((opened, None));
            }
            let cfg = self.cfg.clone();
            let index = opened
                .index
                .as_ref()
                .copied()
                .map_err(|e| std::io::Error::new(e.kind(), e.to_string()));
            let task =
                tokio::task::spawn_blocking(move || Policy::install(index?, &cfg));
            *state = TunState::InstallingPolicy { opened, task };
        }
        let Some((opened, policy)) = state.finish_policy().await else {
            unreachable!("strict routing requires a pending policy installation");
        };
        match policy {
            Ok(policy) => Ok((opened, Some(policy))),
            Err(e) => {
                state.discard_opened(&self.cfg, opened);
                state.stop(&self.cfg).await;
                Err(e.into())
            }
        }
    }

    pub async fn stop(&self) {
        self.state.lock().await.stop(&self.cfg).await;
    }
}

fn log_init_error(e: &Error) {
    match e {
        Error::Io(e) if e.kind() == std::io::ErrorKind::PermissionDenied => error!(
            "tun initialization failed: permission denied. Please make sure the \
             program has the necessary permissions to create and manage TUN \
             interfaces."
        ),
        Error::Io(e) => error!("tun initialization I/O error: {}", e),
        e => error!("tun initialization error: {}", e),
    }
}

#[cfg(test)]
mod tests;
