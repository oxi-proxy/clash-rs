use std::{
    io,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};

use bytes::Bytes;
use futures::{Sink, Stream, ready};
use tokio::sync::{
    Notify,
    mpsc::{Receiver, Sender},
};
use tokio_util::sync::PollSender;

use crate::proxy::transport::message_io::{Duplex, MessageIo};

/// A TCP connection on the WireGuard stack, as seen by the proxy side.
///
/// Data goes through channels to the device task, which is kicked whenever
/// it has something new to do: data to send, a FIN, or room to deliver more.
pub type SocketPair = MessageIo<Duplex<FromDevice, ToDevice>>;

pub fn socket_pair(
    read: Receiver<Bytes>,
    write: Sender<Bytes>,
    kick: Arc<Notify>,
) -> SocketPair {
    MessageIo::wrap(Duplex {
        read: FromDevice {
            rx: read,
            kick: kick.clone(),
        },
        write: ToDevice {
            tx: PollSender::new(write),
            kick,
        },
    })
}

#[derive(Debug)]
pub struct FromDevice {
    rx: Receiver<Bytes>,
    kick: Arc<Notify>,
}

impl Stream for FromDevice {
    type Item = io::Result<Bytes>;

    fn poll_next(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Self::Item>> {
        let data = ready!(self.rx.poll_recv(cx));
        // The device stops reading the socket while the channel is full; the
        // check follows the receive so a fill racing with it is not missed.
        if data.is_some() && self.rx.capacity() <= 1 {
            self.kick.notify_one();
        }
        Poll::Ready(data.map(Ok))
    }
}

impl Drop for FromDevice {
    fn drop(&mut self) {
        self.rx.close();
        self.kick.notify_one();
    }
}

#[derive(Debug)]
pub struct ToDevice {
    tx: PollSender<Bytes>,
    kick: Arc<Notify>,
}

fn closed() -> io::Error {
    io::Error::new(io::ErrorKind::BrokenPipe, "wireguard tcp socket closed")
}

impl Sink<Bytes> for ToDevice {
    type Error = io::Error;

    fn poll_ready(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        self.tx.poll_reserve(cx).map_err(|_| closed())
    }

    fn start_send(mut self: Pin<&mut Self>, item: Bytes) -> io::Result<()> {
        self.tx.send_item(item).map_err(|_| closed())?;
        self.kick.notify_one();
        Ok(())
    }

    fn poll_flush(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_close(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        // The device sends a FIN once the channel is closed and drained.
        if !self.tx.is_closed() {
            self.tx.close();
            self.kick.notify_one();
        }
        Poll::Ready(Ok(()))
    }
}

impl Drop for ToDevice {
    fn drop(&mut self) {
        if !self.tx.is_closed() {
            self.tx.close();
            self.kick.notify_one();
        }
    }
}

#[cfg(test)]
mod tests {
    use anyhow::Context as _;
    use std::time::Duration;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    fn pair(
        cap: usize,
    ) -> (SocketPair, Sender<Bytes>, Receiver<Bytes>, Arc<Notify>) {
        let (to_local, read) = tokio::sync::mpsc::channel(cap);
        let (write, from_local) = tokio::sync::mpsc::channel(cap);
        let kick = Arc::new(Notify::new());
        (
            socket_pair(read, write, kick.clone()),
            to_local,
            from_local,
            kick,
        )
    }

    #[tokio::test]
    async fn full_write_channel_wakes_when_drained() -> anyhow::Result<()> {
        let (mut socket, _to_local, mut from_local, kick) = pair(1);
        socket.write_all(b"one").await?;
        tokio::time::timeout(Duration::from_secs(1), kick.notified())
            .await
            .context("a write kicks the device")?;

        let second = tokio::spawn(async move {
            tokio_test::assert_ok!(socket.write_all(b"two").await);
            socket
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!second.is_finished(), "channel is full");
        assert_eq!(
            from_local.recv().await.context("stream ended early")?,
            &b"one"[..]
        );
        let _socket = tokio::time::timeout(Duration::from_secs(1), second)
            .await
            .context("draining the channel wakes the writer")??;
        assert_eq!(
            from_local.recv().await.context("stream ended early")?,
            &b"two"[..]
        );

        Ok(())
    }

    #[tokio::test]
    async fn closed_device_is_an_error() {
        let (mut socket, _to_local, from_local, _kick) = pair(1);
        drop(from_local);
        let err = tokio_test::assert_err!(socket.write_all(b"x").await);
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
    }

    #[tokio::test]
    async fn shutdown_closes_the_write_channel() -> anyhow::Result<()> {
        let (mut socket, _to_local, mut from_local, kick) = pair(4);
        socket.write_all(b"tail").await?;
        kick.notified().await;
        socket.shutdown().await?;
        tokio::time::timeout(Duration::from_secs(1), kick.notified())
            .await
            .context("shutdown kicks the device")?;
        assert_eq!(
            from_local.recv().await.context("stream ended early")?,
            &b"tail"[..]
        );
        assert!(from_local.recv().await.is_none(), "the device sees the FIN");

        Ok(())
    }

    #[tokio::test]
    async fn reading_from_a_full_channel_kicks_the_device() -> anyhow::Result<()> {
        let (mut socket, to_local, _from_local, kick) = pair(1);
        to_local.send(Bytes::from_static(b"ab")).await?;
        let mut buf = [0u8; 1];
        socket.read_exact(&mut buf).await?;
        tokio::time::timeout(Duration::from_secs(1), kick.notified())
            .await
            .context("room in the channel kicks the device")?;
        socket.read_exact(&mut buf).await?;
        assert_eq!(&buf, b"b");

        drop(to_local);
        assert_eq!(socket.read(&mut buf).await?, 0);

        Ok(())
    }

    #[tokio::test]
    async fn dropping_the_socket_kicks_the_device() -> anyhow::Result<()> {
        let (socket, to_local, mut from_local, kick) = pair(1);
        drop(socket);
        tokio::time::timeout(Duration::from_secs(1), kick.notified())
            .await
            .context("a dropped socket kicks the device")?;
        assert!(to_local.is_closed());
        assert!(from_local.recv().await.is_none());

        Ok(())
    }
}
