//! Exercise the reload loop's production handoff with real component assembly.
//! Only starts inside this task-local scope bypass the system device.

use super::*;
use crate::{Config, RuntimeComponents, create_components, prepare_reload};
use std::cell::RefCell;
use tokio_util::sync::CancellationToken;

#[derive(Clone, Copy, PartialEq, Debug)]
enum Event {
    StopOld,
    Bootstrap,
    Built,
    StartNew,
    StopNew,
    Restore,
}

use Event::*;

struct Probe {
    old: Arc<RuntimeComponents>,
    events: RefCell<Vec<Event>>,
    fail: Option<Event>,
    shutdown: CancellationToken,
    cancel_at: Option<Event>,
}

tokio::task_local! {
    static PROBE: Probe;
}

impl Probe {
    fn record(&self, event: Event) {
        self.events.borrow_mut().push(event);
        if self.cancel_at == Some(event) {
            self.shutdown.cancel();
        }
    }

    fn previous(&self, runner: &TunRunner) -> bool {
        std::ptr::eq(runner, &self.old.tun_runner)
    }
}

pub(crate) fn before_dns() -> crate::Result<()> {
    if PROBE.try_with(|p| {
        p.record(Bootstrap);
        p.fail == Some(Bootstrap)
    }) == Ok(true)
    {
        return Err(Error::DNSError("bootstrap failed".into()));
    }
    Ok(())
}

pub(super) fn built() {
    let _ = PROBE.try_with(|p| p.record(Built));
}

pub(super) fn start(runner: &TunRunner) -> Option<crate::Result<()>> {
    PROBE
        .try_with(|p| {
            let event = if p.previous(runner) {
                Restore
            } else {
                StartNew
            };
            p.record(event);
            if p.fail == Some(event) {
                return Err(Error::Operation("activation failed".into()));
            }
            Ok(())
        })
        .ok()
}

pub(super) fn stopped(runner: &TunRunner) {
    let _ = PROBE.try_with(|p| {
        p.record(if p.previous(runner) { StopOld } else { StopNew });
    });
}

async fn check(
    enabled: bool,
    fail: Option<Event>,
    cancel_at: Option<Event>,
    expected: &[Event],
) -> anyhow::Result<()> {
    crate::setup_default_crypto_provider();
    let cwd = tempfile::tempdir()?;
    let profile = |enable| {
        let mut config = Config::Str(format!(
            "tun: {{enable: {enable}, auto-detect-interface: false}}"
        ))
        .try_parse()?;
        // Fail closed even if a regression moves start outside the scope.
        config.tun.device_id = "invalid://test".into();
        Ok::<_, Error>(config)
    };
    let old = Arc::new(
        create_components(cwd.path().into(), "cache.db", profile(true)?, None)
            .await?,
    );
    let shutdown = CancellationToken::new();
    let probe = Probe {
        old: old.clone(),
        events: RefCell::default(),
        fail,
        shutdown: shutdown.clone(),
        cancel_at,
    };
    let config = profile(enabled)?;
    let (result, events) = PROBE
        .scope(probe, async {
            let result = prepare_reload(
                &old,
                cwd.path().into(),
                "cache.db",
                config,
                &shutdown,
            )
            .await;
            (result, PROBE.with(|p| p.events.take()))
        })
        .await;
    old.stop_listeners().await;
    if let Ok(next) = &result {
        next.stop_listeners().await;
    }
    assert_eq!(events, expected);
    match fail {
        Some(Bootstrap) => assert!(matches!(result, Err(Error::DNSError(_)))),
        Some(StartNew) => assert!(
            matches!(result, Err(Error::Operation(e)) if e == "activation failed")
        ),
        _ if shutdown.is_cancelled() => assert!(
            matches!(result, Err(Error::Operation(e)) if e == "shutting down")
        ),
        _ => drop(result?),
    }
    Ok(())
}

#[tokio::test]
async fn old_tun_forwards_until_the_replacement_is_built() -> anyhow::Result<()> {
    check(true, None, None, &[Bootstrap, Built, StopOld, StartNew]).await?;
    let disabled = if cfg!(windows) {
        [StopOld, Bootstrap, Built, StartNew]
    } else {
        [Bootstrap, Built, StopOld, StartNew]
    };
    check(false, None, None, &disabled).await
}

#[tokio::test]
async fn bootstrap_failure_restores_only_a_suspended_tun() -> anyhow::Result<()> {
    check(true, Some(Bootstrap), None, &[Bootstrap]).await?;
    if cfg!(windows) {
        check(false, Some(Bootstrap), None, &[StopOld, Bootstrap, Restore]).await?;
        check(
            false,
            Some(Bootstrap),
            Some(Bootstrap),
            &[StopOld, Bootstrap],
        )
        .await
    } else {
        check(false, Some(Bootstrap), None, &[Bootstrap]).await
    }
}

#[tokio::test]
async fn activation_failure_cleans_up_before_restore() -> anyhow::Result<()> {
    check(
        true,
        Some(StartNew),
        None,
        &[Bootstrap, Built, StopOld, StartNew, StopNew, Restore],
    )
    .await
}

#[tokio::test]
async fn shutdown_during_handoff_never_restores_the_old_tun() -> anyhow::Result<()> {
    check(true, None, Some(StopOld), &[Bootstrap, Built, StopOld]).await?;
    for (fail, cancel_at) in [
        (None, StartNew),
        (Some(StartNew), StartNew),
        (Some(StartNew), StopNew),
    ] {
        check(
            true,
            fail,
            Some(cancel_at),
            &[Bootstrap, Built, StopOld, StartNew, StopNew],
        )
        .await?;
    }
    Ok(())
}
