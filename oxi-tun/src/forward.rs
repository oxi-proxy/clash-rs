//! Forwarding over one open device. Each outbound binding gets a fresh
//! stack, a handler, and a cancellation token for its TCP sessions.

use std::{
    io,
    sync::Arc,
    task::{Context, Poll},
};

use bytes::{Bytes, BytesMut};
use futures::{Sink, SinkExt, Stream, StreamExt};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use tracing::{debug, error, info, warn};
use tun_rs::{
    AsyncDevice,
    async_framed::{Decoder, DeviceFramed, Encoder},
};
use watfaq_netstack::{
    NetStack, NetStackOptions, Packet, TcpListener, TcpStream, UdpSocket,
};

use crate::{Error, NetworkBindings, network_watch::NetworkWatch};

/// The host decides synchronously whether the stream needs a separate
/// forwarding task, a local session polled by the listener, or neither.
pub enum TcpAction<F, L> {
    Forward(F),
    Local(L),
    Drop,
}

/// One lightweight handler per stack generation. TCP admission must not
/// wait for I/O. Local futures own any permits acquired during admission.
pub trait TunHandler: Clone + Send + Sync + 'static {
    /// Once a newer binding is published, stay true for this generation.
    fn binding_changed(&self) -> bool;

    fn on_tcp(
        self,
        stream: TcpStream,
    ) -> TcpAction<
        impl Future<Output = ()> + Send + 'static,
        impl Future<Output = ()> + Send + 'static,
    >;

    /// Check the binding before admitting each datagram. Returning ends
    /// forwarding unless a newer binding has superseded this generation.
    fn run_udp(self, socket: UdpSocket)
    -> impl Future<Output = ()> + Send + 'static;
}

/// Supplies a snapshot of the host's current outbound binding.
pub trait HandlerFactory: Send + Sync + 'static {
    type Handler: TunHandler;

    fn handler(&self) -> impl Future<Output = Self::Handler> + Send;
}

/// Copies small packets, so that one in a queue does not hold a whole read
/// buffer, and the next read can use that buffer.
struct PacketCodec;

impl Decoder for PacketCodec {
    type Error = io::Error;
    type Item = BytesMut;

    fn decode(&mut self, buf: &mut BytesMut) -> io::Result<Option<BytesMut>> {
        if buf.is_empty() {
            return Ok(None);
        }
        if buf.len() > buf.capacity() / 4 {
            return Ok(Some(buf.split()));
        }
        let packet = BytesMut::from(&buf[..]);
        buf.clear();
        Ok(Some(packet))
    }
}

impl Encoder<Bytes> for PacketCodec {
    type Error = io::Error;

    fn encode(&mut self, packet: Bytes, buf: &mut BytesMut) -> io::Result<()> {
        buf.extend_from_slice(&packet);
        Ok(())
    }
}

/// Forward until stopped or a loop exits. Rebinds reuse the open device.
pub(crate) async fn run(
    device: Arc<AsyncDevice>,
    host: impl HandlerFactory,
    network: impl NetworkBindings,
    cancellation_token: CancellationToken,
    stack_options: NetStackOptions,
) -> Result<(), Error> {
    forward(
        || {
            let mut framed = DeviceFramed::new(device.clone(), PacketCodec);
            // The MTU of a descriptor from a VPN service can't be asked for,
            // and the default size would cut larger packets off.
            let mtu = usize::from(stack_options.mtu);
            if framed.read_buffer_size() < mtu {
                framed.set_read_buffer_size(mtu + 64);
            }
            framed
        },
        host,
        network,
        cancellation_token,
        stack_options,
    )
    .await
}

async fn forward<D>(
    frame: impl FnMut() -> D,
    host: impl HandlerFactory,
    network: impl NetworkBindings,
    cancellation_token: CancellationToken,
    stack_options: NetStackOptions,
) -> Result<(), Error>
where
    D: Stream<Item = io::Result<BytesMut>> + Sink<Bytes, Error = io::Error> + Unpin,
{
    NetworkWatch::new(network)
        .run(|changes| {
            forward_generations(
                frame,
                host,
                changes,
                cancellation_token,
                stack_options,
            )
        })
        .await
}

async fn forward_generations<D>(
    mut frame: impl FnMut() -> D,
    host: impl HandlerFactory,
    mut network_rx: mpsc::Receiver<()>,
    cancellation_token: CancellationToken,
    stack_options: NetStackOptions,
) -> Result<(), Error>
where
    D: Stream<Item = io::Result<BytesMut>> + Sink<Bytes, Error = io::Error> + Unpin,
{
    // The stack is rebuilt over the same device when the outbound interface
    // changes, so sessions started afterwards bind to the new one. TCP
    // sessions accepted by the old stack end with it.
    loop {
        let handler = tokio::select! {
            biased;
            () = cancellation_token.cancelled() => return Ok(()),
            handler = host.handler() => handler,
        };
        let generation = CancellationToken::new();
        let _close_streams = generation.clone().drop_guard();
        let (stack, tcp_listener, udp_socket) =
            NetStack::with_options(stack_options);
        let (tun_sink, tun_stream) = frame().split();
        let (stack_sink, stack_stream) = stack.split();

        let res = tokio::select! {
            e = stack_to_tun(stack_stream, tun_sink) => Some(Err(e)),
            e = tun_to_stack(tun_stream, stack_sink) => Some(Err(e)),
            end = accept_tcp(tcp_listener, &handler, &generation) => end.map(Err),
            () = handler.clone().run_udp(udp_socket) => {
                (!handler.binding_changed()).then_some(Err(Error::Stopped("UDP handler")))
            }
            () = cancellation_token.cancelled() => {
                info!("tun stop signal received");
                Some(Ok(()))
            },
            // A wakeup may describe a binding already adopted by this stack.
            changed = async {
                while !handler.binding_changed() {
                    network_rx.recv().await?;
                }
                Some(())
            } => match changed {
                Some(()) => None,
                None if cancellation_token.is_cancelled() => Some(Ok(())),
                None => Some(Err(Error::Stopped("network watcher"))),
            },
        };
        match res {
            Some(res) => return res,
            None => {
                info!("restarting the TUN stack for the new outbound interface");
            }
        }
    }
}

/// netstack -> TUN. Runs until the stack or the device fails.
///
/// Packets already queued are written as one batch: each is handed to the
/// sink once it is ready, then the batch is flushed once. With TUN offload
/// (Linux) the flush coalesces segments of the same flow into one write, so
/// the receiving app is woken once per batch instead of once per packet;
/// otherwise it is the same packets written back to back.
async fn stack_to_tun(
    from_stack: impl Stream<Item = io::Result<Packet>> + Unpin,
    mut to_tun: impl Sink<Bytes, Error = io::Error> + Unpin,
) -> Error {
    /// With offload the sink keeps a buffer of 64 KiB for each packet of the
    /// largest batch. It flushes by itself at 128 packets.
    const BATCH: usize = 32;

    let mut batches = from_stack.ready_chunks(BATCH);
    while let Some(batch) = batches.next().await {
        let mut stack_err = None;
        let mut res = Ok(());
        for pkt in batch {
            let pkt = match pkt {
                Ok(pkt) => pkt.into_bytes(),
                Err(e) => {
                    stack_err = Some(e);
                    break;
                }
            };
            // Nothing to write; with offload an empty packet would make the
            // coalescing step fail the whole flush.
            if pkt.is_empty() {
                continue;
            }
            // Take the packet only once the sink is ready, so a transient
            // error while it drains an earlier packet never costs this one.
            res = retry_transient(&mut to_tun, |s, cx| s.poll_ready_unpin(cx))
                .await
                .and_then(|()| to_tun.start_send_unpin(pkt));
            if res.is_err() {
                break;
            }
        }
        // Flush even after a stack error, so the packets already taken are
        // written; keep going past transient errors so none is left parked in
        // the sink waiting for the next batch.
        if res.is_ok() {
            res = retry_transient(&mut to_tun, |s, cx| s.poll_flush_unpin(cx)).await;
        }
        if let Err(e) = res {
            error!("failed to send pkt to tun: {}", e);
            break;
        }
        if let Some(e) = stack_err {
            error!("tun stack error: {}", e);
            break;
        }
    }
    Error::Stopped("netstack -> tun")
}

/// TUN -> netstack. Runs until the device or the stack fails.
async fn tun_to_stack(
    mut from_tun: impl Stream<Item = io::Result<BytesMut>> + Unpin,
    mut to_stack: impl Sink<Packet, Error = io::Error> + Unpin,
) -> Error {
    /// With offload a single read can fail on its own (a malformed or
    /// oversized packet tun-rs cannot split); the next read starts clean, so
    /// skip it. Only a run of failures means the device itself is gone.
    const MAX_CONSECUTIVE_READ_ERRORS: u32 = 64;

    let mut read_errors = 0;
    while let Some(pkt) = from_tun.next().await {
        // Reads on Windows don't spend Tokio's budget, so a steady flow of
        // packets would starve the loops that share this task.
        tokio::task::consume_budget().await;
        let pkt = match pkt {
            Ok(pkt) => {
                read_errors = 0;
                pkt
            }
            Err(e) => {
                read_errors += 1;
                if read_errors >= MAX_CONSECUTIVE_READ_ERRORS {
                    error!("tun stream error: {}", e);
                    break;
                }
                warn!("tun read failed, skipping packet: {}", e);
                continue;
            }
        };
        if let Err(e) = to_stack.send(Packet::new(pkt)).await {
            error!("failed to send pkt to stack: {}", e);
            break;
        }
    }
    Error::Stopped("tun -> netstack")
}

/// Keep polling local sessions even while the listener is idle.
/// Return `None` to rebuild when a new stream finds a stale binding.
async fn accept_tcp(
    mut listener: TcpListener,
    handler: &impl TunHandler,
    generation: &CancellationToken,
) -> Option<Error> {
    let mut local_sessions = futures::stream::FuturesUnordered::new();
    loop {
        let stream = tokio::select! {
            next = listener.next() => match next {
                Some(stream) => stream,
                None => return Some(Error::Stopped("TCP listener")),
            },
            _ = local_sessions.next(), if !local_sessions.is_empty() => continue,
        };
        debug!(
            "new tun TCP connection: {} -> {}",
            stream.local_addr(),
            stream.remote_addr()
        );
        // Publication can precede the wakeup by an entire scheduling turn.
        if handler.binding_changed() {
            return None;
        }
        let session = match handler.clone().on_tcp(stream) {
            TcpAction::Drop => continue,
            TcpAction::Local(local) => {
                local_sessions.push(local);
                continue;
            }
            TcpAction::Forward(session) => session,
        };
        let generation = generation.clone();
        tokio::spawn(async move {
            // The stack that accepted the stream is gone once its generation
            // ends, so the stream could never make progress again.
            tokio::select! {
                () = session => {}
                () = generation.cancelled() => {}
            }
        });
    }
}

/// Drive a sink operation (readiness or flush) past write errors that
/// cost a packet but not the device.
///
/// The sink drops the packet that failed and moves on, so every retry makes
/// progress and the loop ends once the buffered packets are drained.
async fn retry_transient<S>(
    sink: &mut S,
    mut op: impl FnMut(&mut S, &mut Context<'_>) -> Poll<io::Result<()>>,
) -> io::Result<()> {
    loop {
        match std::future::poll_fn(|cx| op(&mut *sink, cx)).await {
            Err(e) if is_transient(&e) => {
                warn!("tun write failed, dropping packet: {}", e);
            }
            res => return res,
        }
    }
}

/// The Windows drivers report a send buffer that stays full as TimedOut or
/// WouldBlock. On Unix a link that is down gives EIO or ENETDOWN, and a full
/// queue ENOBUFS.
fn is_transient(e: &io::Error) -> bool {
    #[cfg(unix)]
    if matches!(
        e.raw_os_error(),
        Some(libc::EIO | libc::ENETDOWN | libc::ENOBUFS)
    ) {
        return true;
    }
    matches!(
        e.kind(),
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
    )
}

#[cfg(test)]
mod tests;
