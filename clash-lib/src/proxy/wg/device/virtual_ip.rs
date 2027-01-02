use bytes::Bytes;
use smoltcp::phy::Device;
use tokio::sync::mpsc::{Receiver, Sender};
use tracing::{Instrument, error, trace_span};

use crate::proxy::wg::events::PortProtocol;

pub struct VirtualIpDevice {
    mtu: usize,

    packet_sender: Sender<Bytes>,
    packet_receiver: Receiver<(PortProtocol, Bytes)>,
}

impl VirtualIpDevice {
    pub fn new(
        // send packet to wg stack
        packet_sender: Sender<Bytes>,
        // when wg stack receives a packet, it will send it to this receiver
        mut packet_receiver: Receiver<(PortProtocol, Bytes)>,

        // when wg stack receives a packet, it will send a notification to this
        // sender
        packet_notifier: Sender<()>,
        mtu: usize,
    ) -> Self {
        let (inner_packet_sender, inner_packet_receiver) =
            tokio::sync::mpsc::channel(1024);
        tokio::spawn(async move {
            loop {
                let span = trace_span!("receive_packet");

                match packet_receiver.recv().instrument(span).await {
                    Some((proto, data)) => {
                        // The device is dropped with packets still queued when
                        // the tunnel closes.
                        if inner_packet_sender.send((proto, data)).await.is_err() {
                            break;
                        }
                        let _ = packet_notifier.try_send(());
                    }
                    _ => {
                        break;
                    }
                }
            }
        });

        Self {
            mtu,
            packet_sender,
            packet_receiver: inner_packet_receiver,
        }
    }

    /// Whether the tunnel is behind. Packets then wait in both directions, as a
    /// received one may need an answer.
    pub(super) fn is_full(&self) -> bool {
        self.packet_sender.capacity() == 0
    }

    /// Whether received packets wait, which `receive` refuses while full.
    pub(super) fn has_packets(&self) -> bool {
        !self.packet_receiver.is_empty()
    }
}

impl Device for VirtualIpDevice {
    type RxToken<'a> = RxToken;
    type TxToken<'a> = TxToken;

    fn receive(
        &mut self,
        _timestamp: smoltcp::time::Instant,
    ) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        if self.is_full() {
            return None;
        }
        let (_proto, buffer) = self.packet_receiver.try_recv().ok()?;
        let tx_token = TxToken {
            sender: self.packet_sender.clone(),
        };
        Some((RxToken { buffer }, tx_token))
    }

    fn transmit(
        &mut self,
        _timestamp: smoltcp::time::Instant,
    ) -> Option<Self::TxToken<'_>> {
        if self.is_full() {
            return None;
        }
        Some(TxToken {
            sender: self.packet_sender.clone(),
        })
    }

    fn capabilities(&self) -> smoltcp::phy::DeviceCapabilities {
        let mut caps = smoltcp::phy::DeviceCapabilities::default();
        caps.medium = smoltcp::phy::Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        // Some peers send wrong checksums, and the encryption already protects
        // the packets.
        caps.checksum.udp = smoltcp::phy::Checksum::Tx;
        caps
    }
}

pub struct RxToken {
    buffer: Bytes,
}

impl smoltcp::phy::RxToken for RxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.buffer)
    }
}

pub struct TxToken {
    sender: Sender<Bytes>,
}

impl smoltcp::phy::TxToken for TxToken {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buffer = vec![0u8; len];
        let result = f(&mut buffer);
        match self.sender.try_send(buffer.into()) {
            Ok(_) => {}
            Err(err) => {
                error!("failed to send packet: {}", err);
            }
        }
        result
    }
}
