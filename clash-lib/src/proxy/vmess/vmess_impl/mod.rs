mod cipher;
mod client;
mod datagram;
mod header;
mod kdf;
mod stream;
mod user;

/// A VMess message that breaks the protocol.
fn protocol_error(msg: &'static str) -> std::io::Error {
    crate::common::errors::ProxyError::Protocol(msg.into()).into()
}

pub(crate) const VERSION: u8 = 1;

pub(crate) const OPTION_CHUNK_STREAM: u8 = 1;
type Security = u8;

pub(crate) const SECURITY_AES_128_GCM: Security = 3;
pub(crate) const SECURITY_CHACHA20_POLY1305: Security = 4;
pub(crate) const SECURITY_NONE: Security = 5;

pub(crate) const COMMAND_TCP: u8 = 1;
pub(crate) const COMMAND_UDP: u8 = 2;
/// Has no destination.
pub(crate) const COMMAND_MUX: u8 = 3;

const CHUNK_SIZE: usize = 1 << 14;
const MAX_CHUNK_SIZE: usize = 17 * 1024;

use std::{
    io,
    net::{IpAddr, SocketAddr},
};

use bytes::BufMut;
pub use client::{Builder, VmessOption};
#[cfg(feature = "bench")]
pub use stream::VmessCodec;

use crate::session::SocksAddr;

impl SocksAddr {
    pub(crate) fn write_to_buf_vmess<B: BufMut>(&self, buf: &mut B) {
        match self {
            Self::Ip(SocketAddr::V4(addr)) => {
                buf.put_u16(addr.port());
                buf.put_u8(0x01);
                buf.put_slice(&addr.ip().octets());
            }
            Self::Ip(SocketAddr::V6(addr)) => {
                buf.put_u16(addr.port());
                buf.put_u8(0x03);
                for seg in &addr.ip().segments() {
                    buf.put_u16(*seg);
                }
            }
            Self::Domain(domain_name, port) => {
                buf.put_u16(*port);
                buf.put_u8(0x02);
                buf.put_u8(domain_name.len() as u8);
                buf.put_slice(domain_name.as_bytes());
            }
        }
    }

    /// The reverse of [`Self::write_to_buf_vmess`].
    pub(crate) fn read_from_buf_vmess(buf: &[u8]) -> io::Result<Self> {
        let invalid = || protocol_error("invalid address");
        let (port, rest) = buf.split_first_chunk().ok_or_else(invalid)?;
        let port = u16::from_be_bytes(*port);
        let (kind, rest) = rest.split_first().ok_or_else(invalid)?;
        match kind {
            0x01 => {
                let ip: &[u8; 4] = rest.first_chunk().ok_or_else(invalid)?;
                Ok(Self::from((IpAddr::from(*ip), port)))
            }
            0x02 => {
                let (len, rest) = rest.split_first().ok_or_else(invalid)?;
                let domain = rest.get(..*len as usize).ok_or_else(invalid)?;
                let domain = std::str::from_utf8(domain).map_err(|_| invalid())?;
                Self::try_from((domain.to_owned(), port))
            }
            0x03 => {
                let ip: &[u8; 16] = rest.first_chunk().ok_or_else(invalid)?;
                Ok(Self::from((IpAddr::from(*ip).to_canonical(), port)))
            }
            _ => Err(invalid()),
        }
    }
}
