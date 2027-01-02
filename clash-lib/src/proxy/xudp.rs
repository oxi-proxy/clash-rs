//! XUDP: the packets of one client in a single multiplexed stream, each with
//! its address.
//!
//! A frame is `u16 length | metadata`, then `u16 length | payload` if the
//! metadata says so. The metadata is `u16 session | status | options`, then
//! `network | port | address` for packets.

use std::io;

use bytes::{Buf, BufMut, BytesMut};
use tokio_util::codec::{Decoder, Encoder};
use tracing::debug;

use crate::{
    proxy::{ProxyError, datagram::UdpPacket},
    session::SocksAddr,
};

const STATUS_NEW: u8 = 1;
const STATUS_KEEP: u8 = 2;
const STATUS_END: u8 = 3;
const STATUS_KEEP_ALIVE: u8 = 4;
const OPTION_DATA: u8 = 1;
const OPTION_ERROR: u8 = 2;
const NETWORK_UDP: u8 = 2;
/// Metadata without an address.
const BARE_METADATA: usize = 4;
const MAX_METADATA: usize = 512;
/// Servers may end the stream, with all its destinations, at a larger packet.
const MAX_PAYLOAD: usize = 8192;

/// The client's side.
pub(crate) struct XudpCodec {
    /// Where packets without an address are from.
    destination: SocksAddr,
    opened: bool,
}

impl XudpCodec {
    pub(crate) fn new(destination: SocksAddr) -> Self {
        Self {
            destination,
            opened: false,
        }
    }
}

fn protocol_error(msg: &'static str) -> io::Error {
    ProxyError::Protocol(msg.into()).into()
}

fn be_u16(src: &[u8], at: usize) -> Option<usize> {
    let bytes = src.get(at..at + 2)?;
    Some(u16::from_be_bytes([bytes[0], bytes[1]]) as usize)
}

impl Decoder for XudpCodec {
    type Error = io::Error;
    type Item = UdpPacket;

    fn decode(&mut self, src: &mut BytesMut) -> io::Result<Option<UdpPacket>> {
        loop {
            let Some(metadata_len) = be_u16(src, 0) else {
                return Ok(None);
            };
            if !(BARE_METADATA..=MAX_METADATA).contains(&metadata_len) {
                return Err(protocol_error("invalid xudp metadata length"));
            }
            let metadata_end = 2 + metadata_len;
            let Some(metadata) = src.get(2..metadata_end) else {
                return Ok(None);
            };
            let (status, options) = (metadata[2], metadata[3]);
            let (header_len, data_len) = if options & OPTION_DATA == 0 {
                (metadata_end, 0)
            } else {
                match be_u16(src, metadata_end) {
                    Some(len) => (metadata_end + 2, len),
                    None => return Ok(None),
                }
            };
            let total = header_len + data_len;
            if src.len() < total {
                src.reserve(total - src.len());
                return Ok(None);
            }

            let mut frame = src.split_to(total);
            match status {
                STATUS_KEEP if options & OPTION_ERROR == 0 => {}
                STATUS_KEEP_ALIVE => continue,
                STATUS_KEEP | STATUS_END => {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "ended by the server",
                    ));
                }
                _ => return Err(protocol_error("unexpected xudp frame")),
            }
            if data_len == 0 {
                continue;
            }
            let source = if metadata_len == BARE_METADATA {
                self.destination.clone()
            } else {
                // after the network
                let address = &frame[2 + BARE_METADATA + 1..metadata_end];
                SocksAddr::read_from_buf_vmess(address)?
            };
            frame.advance(header_len);
            return Ok(Some(UdpPacket::new(frame, source, SocksAddr::any_ipv4())));
        }
    }
}

impl Encoder<UdpPacket> for XudpCodec {
    type Error = io::Error;

    fn encode(&mut self, item: UdpPacket, dst: &mut BytesMut) -> io::Result<()> {
        if let Some(domain) = item.dst_addr.domain()
            && domain.len() > u8::MAX as usize
        {
            return Err(ProxyError::Unsupported(
                "xudp domain names longer than 255 bytes".into(),
            )
            .into());
        }
        if !(1..=MAX_PAYLOAD).contains(&item.data.len()) {
            debug!("dropping a udp packet of {} bytes", item.data.len());
            return Ok(());
        }
        let metadata_len = BARE_METADATA + 1 + item.dst_addr.size();
        dst.reserve(2 + metadata_len + 2 + item.data.len());
        dst.put_u16(metadata_len as u16);
        dst.put_u16(0);
        dst.put_u8(if self.opened { STATUS_KEEP } else { STATUS_NEW });
        dst.put_u8(OPTION_DATA);
        dst.put_u8(NETWORK_UDP);
        item.dst_addr.write_to_buf_vmess(dst);
        self.opened = true;

        dst.put_u16(item.data.len() as u16);
        dst.put_slice(&item.data);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;

    fn destination() -> SocksAddr {
        SocksAddr::from((std::net::Ipv4Addr::new(192, 0, 2, 1), 53))
    }

    fn sources(
        codec: &mut XudpCodec,
        wire: &[u8],
    ) -> io::Result<Vec<(SocksAddr, Bytes)>> {
        let mut buf = BytesMut::new();
        let mut packets = Vec::new();
        for byte in wire {
            buf.extend_from_slice(&[*byte]);
            while let Some(packet) = codec.decode(&mut buf)? {
                packets.push((packet.src_addr, packet.data));
            }
        }
        assert!(buf.is_empty());
        Ok(packets)
    }

    #[test]
    fn only_the_first_packet_opens_the_session() -> io::Result<()> {
        let mut codec = XudpCodec::new(destination());
        let mut buf = BytesMut::new();
        let domain = SocksAddr::Domain("test".to_owned(), 80);
        // The empty and the oversized one are not sent.
        for (len, to) in [
            (0, destination()),
            (MAX_PAYLOAD + 1, destination()),
            (2, destination()),
            (1, domain),
        ] {
            codec.encode(
                UdpPacket::new(vec![b'x'; len], destination(), to),
                &mut buf,
            )?;
        }
        assert_eq!(
            &buf[..],
            [
                &b"\x00\x0c\0\0\x01\x01\x02\x00\x35\x01\xc0\x00\x02\x01\x00\x02xx"[..],
                b"\x00\x0d\0\0\x02\x01\x02\x00\x50\x02\x04test\x00\x01x",
            ]
            .concat()
        );
        Ok(())
    }

    #[test]
    fn the_largest_packet_is_sent() -> io::Result<()> {
        let mut buf = BytesMut::new();
        let packet =
            UdpPacket::new(vec![1; MAX_PAYLOAD], destination(), destination());
        XudpCodec::new(destination()).encode(packet, &mut buf)?;
        assert_eq!(buf.len(), 2 + 12 + 2 + MAX_PAYLOAD);
        Ok(())
    }

    #[test]
    fn packets_carry_their_source() -> io::Result<()> {
        let wire = [
            // without data, and a keep-alive with some
            &b"\x00\x04\0\0\x02\x00"[..],
            b"\x00\x04\0\0\x04\x01\x00\x02zz",
            b"\x00\x04\0\0\x02\x01\x00\x01a",
            b"\x00\x0c\0\0\x02\x01\x02\x00\x50\x01\x01\x02\x03\x04\x00\x01b",
            b"\x00\x18\0\0\x02\x01\x02\x00\x50\x03\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\x01\x00\x01c",
            b"\x00\x0d\0\0\x02\x01\x02\x00\x50\x02\x04test\x00\x01d",
        ]
        .concat();
        let packets = sources(&mut XudpCodec::new(destination()), &wire)?;
        let ip = |ip: &str| -> io::Result<SocksAddr> {
            SocksAddr::try_from((ip.to_owned(), 80))
        };
        assert_eq!(
            packets,
            [
                (destination(), Bytes::from_static(b"a")),
                (ip("1.2.3.4")?, Bytes::from_static(b"b")),
                (ip("::1")?, Bytes::from_static(b"c")),
                (ip("test")?, Bytes::from_static(b"d")),
            ]
        );
        Ok(())
    }

    #[test]
    fn bad_and_final_frames_end_the_stream() {
        for (wire, kind) in [
            (&b"\x00\x04\0\0\x03\x00"[..], io::ErrorKind::UnexpectedEof),
            (b"\x00\x04\0\0\x02\x02", io::ErrorKind::UnexpectedEof),
            (b"\x00\x04\0\0\x01\x00", io::ErrorKind::InvalidData),
            (b"\x00\x03", io::ErrorKind::InvalidData),
            (b"\xff\xff", io::ErrorKind::InvalidData),
            // a truncated address
            (
                b"\x00\x08\0\0\x02\x01\x02\x00\x50\x01\x00\x01a",
                io::ErrorKind::InvalidData,
            ),
        ] {
            let mut codec = XudpCodec::new(destination());
            let error = sources(&mut codec, wire).err().map(|e| e.kind());
            assert_eq!(error, Some(kind), "{wire:?}");
        }
    }
}
