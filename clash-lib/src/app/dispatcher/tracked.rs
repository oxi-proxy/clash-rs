use std::{
    future::Future,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, ready},
};

use futures::{Sink, Stream};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::oneshot::{Receiver, error::TryRecvError},
};
use tracing::debug;

use crate::{
    app::router::RuleMatcher,
    proxy::{Connected, datagram::UdpPacket},
    session::Session,
};

use super::statistics_manager::{Manager, TrackerInfo};

/// The connection was closed through the manager (API or memory pressure).
/// Permanent, so marked for the dispatcher to end a UDP session on it.
fn closed_by_manager() -> std::io::Error {
    crate::proxy::datagram::sink_closed(
        std::io::ErrorKind::BrokenPipe,
        "connection closed",
    )
}

/// A stream or datagram whose bytes are counted and that `Manager::close` ends.
pub struct Tracked<T> {
    inner: T,
    manager: Arc<Manager>,
    info: Arc<TrackerInfo>,
    /// `None` once the close signal has been seen. A tokio oneshot
    /// `Receiver` panics if polled again after it resolved, and both halves
    /// of a split datagram (and a close after a read saw EOF) poll it.
    close_notify: Option<Receiver<()>>,
}

impl<T> Tracked<T> {
    pub fn new(
        connected: Connected<T>,
        manager: Arc<Manager>,
        sess: Session,
        rule: Option<&dyn RuleMatcher>,
    ) -> Self {
        let (tx, rx) = tokio::sync::oneshot::channel();
        let info = Arc::new(TrackerInfo {
            uuid: uuid::Uuid::new_v4(),
            session_holder: sess,
            start_time: chrono::Utc::now(),
            rule: rule.map(|x| x.type_name().to_owned()).unwrap_or_default(),
            rule_payload: rule.map(|x| x.payload()).unwrap_or_default(),
            proxy_chain: connected.chain,
            ..Default::default()
        });
        manager.track(info.clone(), tx);
        Self {
            inner: connected.io,
            manager,
            info,
            close_notify: Some(rx),
        }
    }

    #[cfg(test)]
    pub fn info(&self) -> &Arc<TrackerInfo> {
        &self.info
    }

    /// Whether `Manager::close` fired (or the manager dropped the sender).
    /// Registers the task waker while still open.
    fn poll_close_notify(&mut self, cx: &mut Context<'_>) -> bool {
        let Some(rx) = self.close_notify.as_mut() else {
            return true;
        };
        if Pin::new(rx).poll(cx).is_ready() {
            debug!("connection closed: {}", self.info.uuid);
            self.close_notify = None;
            return true;
        }
        false
    }

    /// Like `poll_close_notify`, for callers without a task context.
    fn try_close_notify(&mut self) -> bool {
        let Some(rx) = self.close_notify.as_mut() else {
            return true;
        };
        if matches!(rx.try_recv(), Ok(_) | Err(TryRecvError::Closed)) {
            self.close_notify = None;
            return true;
        }
        false
    }

    /// Runs `poll` unless the connection was closed through the manager.
    fn gated<R>(
        &mut self,
        cx: &mut Context<'_>,
        poll: impl FnOnce(Pin<&mut T>, &mut Context<'_>) -> Poll<std::io::Result<R>>,
    ) -> Poll<std::io::Result<R>>
    where
        T: Unpin,
    {
        if self.poll_close_notify(cx) {
            return Poll::Ready(Err(closed_by_manager()));
        }
        poll(Pin::new(&mut self.inner), cx)
    }

    fn upload(&self, n: usize) {
        self.info.account_upload(&self.manager, n);
    }

    fn download(&self, n: usize) {
        self.info.account_download(&self.manager, n);
    }
}

#[cfg(all(target_os = "linux", feature = "zero_copy"))]
impl Tracked<crate::proxy::AnyStream> {
    /// What the splice path needs, which bypasses the I/O here: the raw socket,
    /// the download and upload counters, and the close signal. `None` without a
    /// raw socket.
    pub fn splice_parts(&mut self) -> Option<SpliceParts<'_>> {
        let socket = self.inner.underlying_socket()?;
        let copy = |download| DirCopy {
            tracker: self.info.clone(),
            manager: self.manager.clone(),
            download,
        };
        Some(SpliceParts {
            socket,
            download: Arc::new(copy(true)),
            upload: Arc::new(copy(false)),
            // Already closed: a receiver whose sender is gone resolves at once.
            closed: self
                .close_notify
                .take()
                .unwrap_or_else(|| tokio::sync::oneshot::channel().1),
        })
    }
}

#[cfg(all(target_os = "linux", feature = "zero_copy"))]
pub struct SpliceParts<'a> {
    pub socket: &'a mut tokio::net::TcpStream,
    pub download: Arc<dyn TrackCopy + Send + Sync>,
    pub upload: Arc<dyn TrackCopy + Send + Sync>,
    pub closed: Receiver<()>,
}

impl<T> Drop for Tracked<T> {
    fn drop(&mut self) {
        debug!("untrack connection: {}", self.info.uuid);
        self.manager.untrack(self.info.uuid);
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for Tracked<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        ready!(this.gated(cx, |io, cx| io.poll_read(cx, buf)))?;
        this.download(buf.filled().len() - before);
        Poll::Ready(Ok(()))
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for Tracked<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        let n = ready!(this.gated(cx, |io, cx| io.poll_write(cx, buf)))?;
        this.upload(n);
        Poll::Ready(Ok(n))
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        let n = ready!(this.gated(cx, |io, cx| io.poll_write_vectored(cx, bufs)))?;
        this.upload(n);
        Poll::Ready(Ok(n))
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        self.get_mut().gated(cx, |io, cx| io.poll_flush(cx))
    }

    fn poll_shutdown(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        self.get_mut().gated(cx, |io, cx| io.poll_shutdown(cx))
    }
}

impl<T> Stream for Tracked<T>
where
    T: Stream<Item = UdpPacket> + Unpin,
{
    type Item = UdpPacket;

    fn poll_next(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Self::Item>> {
        // Ends (no error) on close. Poll (not try_recv) so the task waker is
        // registered and an idle receiver wakes on close.
        if self.poll_close_notify(cx) {
            return Poll::Ready(None);
        }
        let r = Pin::new(&mut self.inner).poll_next(cx);
        if let Poll::Ready(Some(pkt)) = &r {
            self.download(pkt.data.len());
        }
        r
    }
}

impl<T> Sink<UdpPacket> for Tracked<T>
where
    T: Sink<UdpPacket, Error = std::io::Error> + Unpin,
{
    type Error = std::io::Error;

    fn poll_ready(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        self.get_mut().gated(cx, |io, cx| io.poll_ready(cx))
    }

    fn start_send(mut self: Pin<&mut Self>, item: UdpPacket) -> std::io::Result<()> {
        // No task context here; poll_ready/poll_flush register the close waker.
        if self.try_close_notify() {
            return Err(closed_by_manager());
        }
        let upload = item.data.len();
        Pin::new(&mut self.inner).start_send(item)?;
        self.upload(upload);
        Ok(())
    }

    fn poll_flush(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        self.get_mut().gated(cx, |io, cx| io.poll_flush(cx))
    }

    fn poll_close(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        self.get_mut().gated(cx, |io, cx| io.poll_close(cx))
    }
}

#[cfg(all(target_os = "linux", feature = "zero_copy"))]
pub trait TrackCopy {
    fn track(&self, total: usize);
}

#[cfg(all(target_os = "linux", feature = "zero_copy"))]
pub struct DirCopy {
    tracker: Arc<TrackerInfo>,
    manager: Arc<Manager>,
    download: bool,
}

#[cfg(all(target_os = "linux", feature = "zero_copy"))]
impl TrackCopy for DirCopy {
    fn track(&self, n: usize) {
        if self.download {
            self.tracker.account_download(&self.manager, n);
        } else {
            self.tracker.account_upload(&self.manager, n);
        }
    }
}

#[cfg(test)]
mod tests {
    use futures::{SinkExt, StreamExt};

    use super::*;
    use crate::proxy::datagram::is_sink_closed;

    fn tracked<T>(manager: &Arc<Manager>, io: T) -> Tracked<T> {
        Tracked::new(
            Connected::new(io, "test"),
            manager.clone(),
            Session::default(),
            None,
        )
    }

    /// Datagram that accepts every packet and never receives one.
    struct Idle;

    impl Stream for Idle {
        type Item = UdpPacket;

        fn poll_next(
            self: Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> Poll<Option<UdpPacket>> {
            Poll::Pending
        }
    }

    impl Sink<UdpPacket> for Idle {
        type Error = std::io::Error;

        fn poll_ready(
            self: Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn start_send(self: Pin<&mut Self>, _: UdpPacket) -> std::io::Result<()> {
            Ok(())
        }

        fn poll_flush(
            self: Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_close(
            self: Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    /// Closing a UDP connection through the manager is seen by both halves
    /// of the split datagram. The second one used to poll the already
    /// resolved oneshot again, which panics (and aborts the process in
    /// release builds).
    #[tokio::test]
    async fn manager_close_is_seen_by_both_datagram_halves() {
        let manager = Manager::new();
        let d = tracked(&manager, Idle);
        let id = d.info.uuid;
        let (mut w, mut r) = d.split();

        manager.close(id).await;
        assert!(r.next().await.is_none(), "reader ends on close");

        let err = w.close().await.unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::BrokenPipe);
        assert!(is_sink_closed(&err), "a closed connection is final");
        let err = w.send(UdpPacket::default()).await.unwrap_err();
        assert!(is_sink_closed(&err));
    }

    #[derive(Default)]
    enum VectoredMode {
        #[default]
        Full,
        Partial(usize),
        Fail,
        Pending,
    }

    /// Writer that only takes vectored writes, recording the slice count.
    #[derive(Default)]
    struct VectoredSink {
        data: Vec<u8>,
        vectored_calls: usize,
        mode: VectoredMode,
        not_vectored: bool,
    }

    impl AsyncWrite for VectoredSink {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
            _: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            panic!("vectored write expected");
        }

        fn poll_write_vectored(
            mut self: Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
            bufs: &[std::io::IoSlice<'_>],
        ) -> Poll<std::io::Result<usize>> {
            self.vectored_calls += 1;
            let limit = match self.mode {
                VectoredMode::Full => usize::MAX,
                VectoredMode::Partial(n) => n,
                VectoredMode::Fail => {
                    return Poll::Ready(Err(std::io::ErrorKind::Other.into()));
                }
                VectoredMode::Pending => return Poll::Pending,
            };
            let all: Vec<u8> = bufs.iter().flat_map(|b| b.iter().copied()).collect();
            let n = all.len().min(limit);
            self.data.extend_from_slice(&all[..n]);
            Poll::Ready(Ok(n))
        }

        fn is_write_vectored(&self) -> bool {
            !self.not_vectored
        }

        fn poll_flush(
            self: Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(
            self: Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn vectored_write_is_forwarded_and_counted() {
        use std::{io::IoSlice, sync::atomic::Ordering};
        use tokio::io::AsyncWriteExt;

        let manager = Manager::new();
        let mut w = tracked(&manager, VectoredSink::default());
        assert!(w.is_write_vectored());
        let n = w
            .write_vectored(&[IoSlice::new(b"hello "), IoSlice::new(b"world")])
            .await
            .unwrap();
        assert_eq!(n, 11);
        assert_eq!(w.inner.vectored_calls, 1);
        assert_eq!(w.inner.data, b"hello world");
        let info = w.info.clone();
        assert_eq!(info.upload_total.load(Ordering::Relaxed), 11);

        let plain = VectoredSink {
            not_vectored: true,
            ..Default::default()
        };
        assert!(!tracked(&manager, plain).is_write_vectored());

        let partial = VectoredSink {
            mode: VectoredMode::Partial(3),
            ..Default::default()
        };
        let mut w = tracked(&manager, partial);
        let n = w
            .write_vectored(&[IoSlice::new(b"hello "), IoSlice::new(b"world")])
            .await
            .unwrap();
        assert_eq!(n, 3);
        let info = w.info.clone();
        assert_eq!(info.upload_total.load(Ordering::Relaxed), 3);

        let failing = VectoredSink {
            mode: VectoredMode::Fail,
            ..Default::default()
        };
        let mut w = tracked(&manager, failing);
        assert!(w.write_vectored(&[IoSlice::new(b"x")]).await.is_err());
        let info = w.info.clone();
        assert_eq!(info.upload_total.load(Ordering::Relaxed), 0);
    }

    /// A vectored write parked on the inner writer wakes and fails on close.
    #[tokio::test]
    async fn pending_vectored_write_fails_on_manager_close() {
        use std::{io::IoSlice, sync::atomic::Ordering, time::Duration};
        use tokio::io::AsyncWriteExt;

        let manager = Manager::new();
        let pending = VectoredSink {
            mode: VectoredMode::Pending,
            ..Default::default()
        };
        let mut w = tracked(&manager, pending);
        let info = w.info.clone();
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            let mut started_tx = Some(started_tx);
            let r = std::future::poll_fn(|cx| {
                let r =
                    Pin::new(&mut w).poll_write_vectored(cx, &[IoSlice::new(b"x")]);
                if let Some(tx) = started_tx.take() {
                    let _ = tx.send(());
                }
                r
            })
            .await;
            (r, w)
        });
        started_rx.await.unwrap();
        manager.close(info.uuid).await;

        let (r, mut w) = tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .expect("close must wake the parked write")
            .unwrap();
        assert_eq!(r.unwrap_err().kind(), std::io::ErrorKind::BrokenPipe);
        assert_eq!(w.inner.vectored_calls, 1, "closed stream must not write");
        assert_eq!(info.upload_total.load(Ordering::Relaxed), 0);
        let err = w.write_vectored(&[IoSlice::new(b"x")]).await.unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::BrokenPipe);
    }

    /// Sink whose `start_send` always fails.
    struct Rejecting;

    impl Sink<UdpPacket> for Rejecting {
        type Error = std::io::Error;

        fn poll_ready(
            self: Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn start_send(self: Pin<&mut Self>, _: UdpPacket) -> std::io::Result<()> {
            Err(std::io::ErrorKind::Other.into())
        }

        fn poll_flush(
            self: Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_close(
            self: Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn datagram_upload_counted_only_after_inner_accepts() {
        use std::sync::atomic::Ordering;

        let manager = Manager::new();
        let pkt = || UdpPacket {
            data: vec![0u8; 100],
            ..Default::default()
        };

        let mut bad = tracked(&manager, Rejecting);
        assert!(Pin::new(&mut bad).start_send(pkt()).is_err());
        assert_eq!(bad.info.upload_total.load(Ordering::Relaxed), 0);

        let mut good = tracked(&manager, Idle);
        Pin::new(&mut good).start_send(pkt()).unwrap();
        assert_eq!(good.info.upload_total.load(Ordering::Relaxed), 100);
    }
}
