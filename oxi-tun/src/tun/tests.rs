use super::*;
use crate::{TcpAction, TcpStream, TunHandler, UdpSocket};
use std::future::{Ready, pending};

#[derive(Clone, Default)]
struct Host {
    unregistered: CancellationToken,
}

impl TunHost for Host {
    type Network = Self;
    type Registration = tokio_util::sync::DropGuard;

    fn register(&self, _: u32) -> Self::Registration {
        self.unregistered.clone().drop_guard()
    }

    fn network_changes(&self) -> Self {
        self.clone()
    }
}

impl NetworkChanges for Host {
    async fn rebound(&mut self) {
        pending().await
    }
}

impl HandlerFactory for Host {
    type Handler = Self;

    async fn handler(&self) -> Self {
        self.clone()
    }
}

impl TunHandler for Host {
    fn on_tcp(
        self,
        _: TcpStream,
    ) -> TcpAction<
        impl Future<Output = ()> + Send + 'static,
        impl Future<Output = ()> + Send + 'static,
    > {
        TcpAction::<Ready<()>, Ready<()>>::Drop
    }

    async fn run_udp(self, _: UdpSocket) {
        pending().await
    }
}

fn invalid_tun() -> Tun<Host> {
    Tun::new(
        TunOptions {
            // Tests inject a running state. Never restore a real FreeBSD FIB.
            enable: !cfg!(target_os = "freebsd"),
            device_id: "invalid://test".into(),
            ..Default::default()
        },
        Host::default(),
    )
}

#[tokio::test]
async fn disabled_tun_never_opens_a_device() -> anyhow::Result<()> {
    let runner = Tun::new(
        TunOptions {
            device_id: "invalid://test".into(),
            ..Default::default()
        },
        Host::default(),
    );
    runner.start().await?;
    runner.stop().await;
    assert!(matches!(*runner.state.lock().await, TunState::Disabled));
    runner.start().await?;
    Ok(())
}

#[tokio::test]
async fn finished_tun_task_is_reopened() {
    let runner = invalid_tun();
    let task = tokio::spawn(async { Ok(()) });
    while !task.is_finished() {
        tokio::task::yield_now().await;
    }
    *runner.state.lock().await = TunState::Forwarding(ForwardingTask {
        cancel: CancellationToken::new(),
        created: false,
        receiving: None,
        task,
    });
    assert!(
        matches!(runner.start().await, Err(Error::InvalidConfig(_))),
        "must attempt to open the configured device"
    );
    assert!(matches!(*runner.state.lock().await, TunState::Stopped));
}

#[tokio::test]
async fn interrupted_tun_stop_is_completed_before_reopening() -> anyhow::Result<()> {
    let runner = invalid_tun();
    let cancel = CancellationToken::new();
    let (release, wait_for_release) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(async {
        wait_for_release.await.map_err(std::io::Error::other)?;
        Ok(())
    });
    *runner.state.lock().await = TunState::Forwarding(ForwardingTask {
        cancel: cancel.clone(),
        created: false,
        receiving: Some(runner.host.register(1)),
        task,
    });

    runner.start().await?;
    assert!(!cancel.is_cancelled());
    {
        let mut stop = std::pin::pin!(runner.stop());
        assert!(futures::poll!(&mut stop).is_pending());
    }
    assert!(cancel.is_cancelled());
    assert!(!runner.host.unregistered.is_cancelled());
    assert!(matches!(*runner.state.lock().await, TunState::Stopping(_)));

    let mut restart = std::pin::pin!(runner.start());
    assert!(futures::poll!(&mut restart).is_pending());
    assert!(release.send(()).is_ok());
    assert!(
        matches!(restart.await, Err(Error::InvalidConfig(_))),
        "must reopen the device after joining"
    );
    assert!(matches!(*runner.state.lock().await, TunState::Stopped));
    assert!(runner.host.unregistered.is_cancelled());
    Ok(())
}

#[tokio::test]
async fn interrupted_tun_cleanup_is_completed_before_reopening() {
    let runner = invalid_tun();
    let (release, wait_for_release) = tokio::sync::oneshot::channel();
    *runner.state.lock().await = TunState::CleaningUp(tokio::spawn(async {
        assert!(wait_for_release.await.is_ok());
        true
    }));

    {
        let mut stop = std::pin::pin!(runner.stop());
        assert!(futures::poll!(&mut stop).is_pending());
    }
    let mut restart = std::pin::pin!(runner.start());
    assert!(futures::poll!(&mut restart).is_pending());
    assert!(release.send(()).is_ok());
    assert!(
        matches!(restart.await, Err(Error::InvalidConfig(_))),
        "must reopen the device after cleanup"
    );
    assert!(matches!(*runner.state.lock().await, TunState::Stopped));
}
