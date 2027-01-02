//! UDP over TCP v2.

use std::io;

use bytes::{Buf, BufMut, Bytes, BytesMut};
use tokio_util::codec::{Decoder, Encoder};
use tracing::debug;

use crate::{
    proxy::{ProxyError, datagram::UdpPacket},
    session::{SocksAddr, SocksAddrType},
};

/// The address types of UDP over TCP, by their value.
const FAMILIES: [u8; 3] =
    [SocksAddrType::V4, SocksAddrType::V6, SocksAddrType::DOMAIN];

/// Takes one packet: `u16 length | payload`, after the address of the remote
/// unless the stream has a `fixed` one.
fn decode_packet(
    src: &mut BytesMut,
    fixed: Option<&SocksAddr>,
) -> io::Result<Option<(SocksAddr, Bytes)>> {
    let Some(&family) = src.first() else {
        return Ok(None);
    };
    let addr_len = if fixed.is_some() {
        0
    } else {
        let atyp = *FAMILIES.get(family as usize).ok_or_else(|| {
            ProxyError::Protocol("invalid anytls udp address family".into())
        })?;
        match SocksAddr::encoded_len(atyp, src)? {
            Some(len) => len,
            None => return Ok(None),
        }
    };
    let header_len = addr_len + 2;
    if src.len() < header_len {
        return Ok(None);
    }
    let data_len = u16::from_be_bytes([src[addr_len], src[addr_len + 1]]) as usize;
    let total = header_len + data_len;
    if src.len() < total {
        src.reserve(total - src.len());
        return Ok(None);
    }

    let mut packet = src.split_to(total);
    let remote = match fixed {
        Some(remote) => remote.clone(),
        None => {
            packet[0] = FAMILIES[family as usize];
            SocksAddr::peek_read(&packet[..addr_len])?
        }
    };
    packet.advance(header_len);
    Ok(Some((remote, packet.freeze())))
}

/// The reverse of [`decode_packet`]. `remote` is `None` if it is fixed.
fn encode_packet(remote: Option<&SocksAddr>, data: &[u8], dst: &mut BytesMut) {
    let Ok(data_len) = u16::try_from(data.len()) else {
        debug!("dropping oversized udp packet: {} bytes", data.len());
        return;
    };
    dst.reserve(remote.map_or(0, SocksAddr::size) + 2 + data.len());
    if let Some(remote) = remote {
        let start = dst.len();
        remote.write_buf(dst);
        dst[start] = match remote {
            SocksAddr::Ip(addr) if addr.is_ipv4() => 0,
            SocksAddr::Ip(_) => 1,
            SocksAddr::Domain(..) => 2,
        };
    }
    dst.put_u16(data_len);
    dst.put_slice(data);
}

/// The client's side. Every packet carries its address.
pub(super) struct ClientCodec;

impl Decoder for ClientCodec {
    type Error = io::Error;
    type Item = UdpPacket;

    fn decode(&mut self, src: &mut BytesMut) -> io::Result<Option<UdpPacket>> {
        let packet = decode_packet(src, None)?;
        Ok(packet.map(|(remote, data)| {
            UdpPacket::new(data, remote, SocksAddr::any_ipv4())
        }))
    }
}

impl Encoder<UdpPacket> for ClientCodec {
    type Error = io::Error;

    fn encode(&mut self, item: UdpPacket, dst: &mut BytesMut) -> io::Result<()> {
        encode_packet(Some(&item.dst_addr), &item.data, dst);
        Ok(())
    }
}

/// The server's side.
pub(super) struct ServerCodec {
    pub user: Option<String>,
    pub source: SocksAddr,
    /// Set if the client asked for a single destination.
    pub destination: Option<SocksAddr>,
}

impl Decoder for ServerCodec {
    type Error = io::Error;
    type Item = UdpPacket;

    fn decode(&mut self, src: &mut BytesMut) -> io::Result<Option<UdpPacket>> {
        let packet = decode_packet(src, self.destination.as_ref())?;
        Ok(packet.map(|(remote, data)| UdpPacket {
            data,
            src_addr: self.source.clone(),
            dst_addr: remote,
            inbound_user: self.user.clone(),
        }))
    }
}

impl Encoder<UdpPacket> for ServerCodec {
    type Error = io::Error;

    fn encode(&mut self, item: UdpPacket, dst: &mut BytesMut) -> io::Result<()> {
        let remote = self.destination.is_none().then_some(&item.src_addr);
        encode_packet(remote, &item.data, dst);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use super::*;

    fn source() -> SocksAddr {
        SocksAddr::from((Ipv4Addr::new(192, 0, 2, 1), 1000))
    }

    #[test]
    fn packets_carry_their_address() -> anyhow::Result<()> {
        let mut codec = ServerCodec {
            user: Some("alice".to_owned()),
            source: source(),
            destination: None,
        };
        let frames: [(&[u8], SocksAddr); 3] = [
            (
                b"\x00\x01\x02\x03\x04\x00\x35\x00\x02hi",
                SocksAddr::from((Ipv4Addr::new(1, 2, 3, 4), 53)),
            ),
            (
                b"\x01\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\x01\x00\x35\x00\x02hi",
                SocksAddr::from((Ipv6Addr::LOCALHOST, 53)),
            ),
            (
                b"\x02\x04test\x00\x35\x00\x02hi",
                SocksAddr::Domain("test".to_owned(), 53),
            ),
        ];
        for (frame, address) in frames {
            for end in 0..frame.len() {
                let mut partial = BytesMut::from(&frame[..end]);
                assert!(codec.decode(&mut partial)?.is_none());
            }
            let mut buf = BytesMut::from(frame);
            let packet = codec
                .decode(&mut buf)?
                .ok_or_else(|| anyhow::anyhow!("no packet"))?;
            assert!(buf.is_empty());
            assert_eq!(packet.data, b"hi"[..]);
            assert_eq!(packet.src_addr, source());
            assert_eq!(packet.dst_addr, address);
            assert_eq!(packet.inbound_user.as_deref(), Some("alice"));

            let reply = UdpPacket::new(packet.data, address.clone(), source());
            codec.encode(reply, &mut buf)?;
            assert_eq!(&buf[..], frame);

            let packet = ClientCodec
                .decode(&mut buf)?
                .ok_or_else(|| anyhow::anyhow!("no packet"))?;
            assert_eq!(packet.data, b"hi"[..]);
            assert_eq!(packet.src_addr, address);
            let request = UdpPacket::new(packet.data, source(), address);
            ClientCodec.encode(request, &mut buf)?;
            assert_eq!(&buf[..], frame);
        }
        assert!(codec.decode(&mut BytesMut::from(&b"\x03"[..])).is_err());
        Ok(())
    }

    #[test]
    fn a_fixed_destination_is_not_repeated() -> anyhow::Result<()> {
        let destination = SocksAddr::Domain("test".to_owned(), 53);
        let mut codec = ServerCodec {
            user: Some("alice".to_owned()),
            source: source(),
            destination: Some(destination.clone()),
        };
        let mut buf = BytesMut::from(&b"\x00\x02hi"[..]);
        let packet = codec
            .decode(&mut buf)?
            .ok_or_else(|| anyhow::anyhow!("no packet"))?;
        assert_eq!(packet.src_addr, source());
        assert_eq!(packet.dst_addr, destination);
        assert_eq!(packet.inbound_user.as_deref(), Some("alice"));
        codec.encode(packet, &mut buf)?;
        assert_eq!(&buf[..], b"\x00\x02hi");
        Ok(())
    }

    #[test]
    fn empty_packets_are_sent_but_oversized_ones_are_not() -> io::Result<()> {
        let mut buf = BytesMut::new();
        for len in [u16::MAX as usize + 1, 0] {
            let packet = UdpPacket::new(vec![0; len], source(), source());
            ClientCodec.encode(packet, &mut buf)?;
        }
        assert_eq!(&buf[..], b"\x00\xc0\x00\x02\x01\x03\xe8\x00\x00");
        let packet = ClientCodec.decode(&mut buf)?;
        assert!(packet.is_some_and(|packet| packet.data.is_empty()));
        Ok(())
    }
}
