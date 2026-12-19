use std::collections::VecDeque;

use super::*;
use tokio::{sync::mpsc, time::timeout};

struct Channel(mpsc::UnboundedReceiver<u32>);

impl LinkEvents for Channel {
    async fn next(&mut self) -> io::Result<u32> {
        self.0
            .recv()
            .await
            .ok_or(io::ErrorKind::UnexpectedEof.into())
    }
}

#[derive(Default)]
struct Script {
    sources: VecDeque<io::Result<Channel>>,
    outcomes: VecDeque<BindingChange<()>>,
    inspections: Vec<bool>,
}

impl NetworkBindings for Script {
    type Snapshot = ();
    type Source = Channel;

    fn observers(&self) -> (impl NetworkObserver<()>, impl NetworkObserver<()>) {
        ((), ())
    }

    fn open(&mut self) -> io::Result<Channel> {
        self.sources.pop_front().ok_or(io::ErrorKind::Unsupported)?
    }

    async fn affects_outbound(&self, index: u32) -> bool {
        index == 1
    }

    async fn refresh(&mut self, affected: bool) -> BindingChange<()> {
        self.inspections.push(affected);
        self.outcomes
            .pop_front()
            .unwrap_or(BindingChange::Rebound(()))
    }
}

#[tokio::test(start_paused = true)]
async fn bursts_keep_affected_events_and_the_same_source_across_rebinds()
-> anyhow::Result<()> {
    let (tx, rx) = mpsc::unbounded_channel();
    let mut watch = NetworkWatch::new(Script {
        sources: [Ok(Channel(rx))].into(),
        outcomes: [BindingChange::Unchanged].into(),
        ..Default::default()
    });
    tx.send(2)?;
    let started = Instant::now();
    assert!(timeout(QUIET * 2, watch.rebound()).await.is_err());
    assert_eq!(watch.bindings.inspections, [false]);

    for index in [2, 1, 2] {
        tx.send(index)?;
    }
    timeout(QUIET * 2, watch.rebound()).await?;
    assert_eq!(started.elapsed(), QUIET * 3);
    tx.send(2)?;
    timeout(QUIET * 2, watch.rebound()).await?;
    assert_eq!(watch.bindings.inspections, [false, true, false]);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn a_burst_is_inspected_within_the_settle_limit() -> anyhow::Result<()> {
    let (tx, rx) = mpsc::unbounded_channel();
    let mut watch = NetworkWatch::new(Script {
        sources: [Ok(Channel(rx))].into(),
        ..Default::default()
    });
    let started = Instant::now();
    let burst = async {
        while tx.send(1).is_ok() {
            sleep(QUIET / 2).await;
        }
    };
    tokio::select! {
        () = burst => anyhow::bail!("lost subscription"),
        result = timeout(SETTLE_LIMIT + QUIET, watch.rebound()) => result?,
    }
    assert_eq!(started.elapsed(), SETTLE_LIMIT);
    assert_eq!(watch.bindings.inspections, [true]);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn lost_events_force_inspection_and_reset_then_keep_listening()
-> anyhow::Result<()> {
    let (tx, rx) = mpsc::unbounded_channel();
    let mut watch = NetworkWatch::new(Script {
        sources: [
            Ok(Channel(mpsc::unbounded_channel().1)),
            Err(io::Error::other("no route socket")),
            Ok(Channel(rx)),
        ]
        .into(),
        outcomes: [BindingChange::Reset(())].into(),
        ..Default::default()
    });
    let started = Instant::now();
    let change = async {
        sleep(REOPEN_FIRST * 4).await;
        tx.send(2)
    };
    let (result, sent) =
        tokio::join!(timeout(REOPEN_FIRST * 6, watch.rebound()), change);
    sent?;
    result?;
    assert_eq!(started.elapsed(), REOPEN_FIRST * 4 + QUIET);
    assert_eq!(watch.bindings.inspections, [true, false]);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn reconnect_caps_backoff_and_rebinds_without_another_event()
-> anyhow::Result<()> {
    let (_tx, rx) = mpsc::unbounded_channel();
    let mut script = Script::default();
    script
        .sources
        .push_back(Ok(Channel(mpsc::unbounded_channel().1)));
    for _ in 0..7 {
        script
            .sources
            .push_back(Err(io::Error::other("route socket unavailable")));
    }
    script.sources.push_back(Ok(Channel(rx)));
    let mut watch = NetworkWatch::new(script);
    let started = Instant::now();
    let delay = REOPEN_FIRST * 63 + REOPEN_MAX * 2;
    timeout(delay + QUIET, watch.rebound()).await?;
    assert_eq!(started.elapsed(), delay);
    assert_eq!(watch.bindings.inspections, [true]);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn missing_interface_retries_without_events_and_caps_backoff()
-> anyhow::Result<()> {
    let (tx, rx) = mpsc::unbounded_channel();
    let mut watch = NetworkWatch::new(Script {
        sources: [Ok(Channel(rx))].into(),
        outcomes: (0..7).map(|_| BindingChange::Missing).collect(),
        ..Default::default()
    });
    tx.send(2)?;
    let started = Instant::now();
    let delay = QUIET + MISSING_FIRST * 31 + MISSING_MAX * 2;
    timeout(delay + QUIET, watch.rebound()).await?;
    assert_eq!(started.elapsed(), delay);
    assert_eq!(
        watch.bindings.inspections,
        [false, true, true, true, true, true, true, true]
    );
    Ok(())
}

struct Gated(mpsc::Sender<(u32, tokio::sync::oneshot::Sender<()>)>);

impl NetworkObserver<u32> for Gated {
    async fn observe(&mut self, &snapshot: &u32) {
        let (release, wait) = tokio::sync::oneshot::channel();
        if self.0.send((snapshot, release)).await.is_ok() {
            let _ = wait.await;
        }
    }
}

#[tokio::test]
async fn subscriptions_coalesce_independently_and_deliver_the_last_snapshot()
-> anyhow::Result<()> {
    use anyhow::Context;
    timeout(Duration::from_secs(3), async {
        let (dns, mut resets) = mpsc::channel(1);
        let (diagnostics, mut logs) = mpsc::channel(1);
        let mut subscriptions = Subscriptions::new(Gated(dns), Gated(diagnostics));
        subscriptions.publish(1);
        let (first, allow_dns) = resets.recv().await.context("no DNS reset")?;
        assert_eq!(first, 1);
        for i in 1..32 {
            let (logged, release) = logs.recv().await.context("no diagnostic")?;
            assert_eq!(logged, i);
            subscriptions.publish(i + 1);
            assert!(release.send(()).is_ok());
        }
        let (logged, allow_log) = logs.recv().await.context("no diagnostic")?;
        assert_eq!(logged, 32);
        assert!(resets.is_empty());
        assert!(allow_dns.send(()).is_ok());
        let (last, done) = resets.recv().await.context("no final reset")?;
        assert_eq!(last, 32);
        assert!(done.send(()).is_ok());
        subscriptions.publish(33);
        let (next, pending) = resets.recv().await.context("no next reset")?;
        assert_eq!(next, 33);
        assert!(logs.is_empty());
        assert!(allow_log.send(()).is_ok());
        let (last, logging) = logs.recv().await.context("no final diagnostic")?;
        assert_eq!(last, 33);
        subscriptions.tasks.shutdown().await;
        assert!(pending.is_closed());
        assert!(logging.is_closed());
        assert!(resets.recv().await.is_none());
        assert!(logs.recv().await.is_none());
        anyhow::Ok(())
    })
    .await?
}
