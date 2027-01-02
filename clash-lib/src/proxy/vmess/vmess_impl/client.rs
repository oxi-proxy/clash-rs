use std::io;

use crate::{
    common::{errors::ProxyError, io::chunked::ChunkedStream, utils},
    proxy::{AnyStream, datagram::FramedDatagram, xudp::XudpCodec},
    session::SocksAddr,
};

use super::{
    COMMAND_MUX, COMMAND_TCP, COMMAND_UDP, SECURITY_AES_128_GCM,
    SECURITY_CHACHA20_POLY1305, SECURITY_NONE, Security,
    datagram::VmessPacketCodec,
    stream::{VmessCodec, handshake},
    user::{self, new_alter_id_list},
};

#[derive(Clone)]
pub struct VmessOption {
    pub uuid: String,
    pub alter_id: u16,
    pub security: String,
    pub dst: SocksAddr,
}

pub struct Builder {
    pub user: Vec<user::ID>,
    pub security: Security,
    pub is_aead: bool,
    pub dst: SocksAddr,
}

impl Builder {
    pub fn new(opt: &VmessOption) -> io::Result<Self> {
        let uuid = uuid::Uuid::parse_str(&opt.uuid).map_err(|_| {
            ProxyError::InvalidConfig(
                "invalid uuid format, should be \
                 xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
                    .into(),
            )
        })?;

        let security = match opt.security.to_lowercase().as_str() {
            "chacha20-poly1305" => SECURITY_CHACHA20_POLY1305,
            "aes-128-gcm" => SECURITY_AES_128_GCM,
            "none" => SECURITY_NONE,
            "auto" => match std::env::consts::ARCH {
                "x86_64" | "s390x" | "aarch64" => SECURITY_AES_128_GCM,
                _ => SECURITY_CHACHA20_POLY1305,
            },
            _ => {
                return Err(ProxyError::InvalidConfig(format!(
                    "invalid security {}",
                    opt.security
                ))
                .into());
            }
        };

        Ok(Self {
            user: new_alter_id_list(&user::new_id(&uuid), opt.alter_id),
            security,
            is_aead: opt.alter_id == 0,
            dst: opt.dst.clone(),
        })
    }

    pub async fn proxy_stream(
        &self,
        mut stream: AnyStream,
    ) -> io::Result<AnyStream> {
        let codec = self.handshake(&mut stream, COMMAND_TCP).await?;
        Ok(Box::new(ChunkedStream::new(stream, codec)))
    }

    pub async fn proxy_datagram(
        &self,
        mut stream: AnyStream,
    ) -> io::Result<FramedDatagram<VmessPacketCodec>> {
        let codec = self.handshake(&mut stream, COMMAND_UDP).await?;
        let codec = VmessPacketCodec::new(codec, self.dst.clone());
        Ok(FramedDatagram::new(stream, codec, "vmess"))
    }

    pub async fn proxy_xudp(
        &self,
        mut stream: AnyStream,
    ) -> io::Result<FramedDatagram<XudpCodec>> {
        let codec = self.handshake(&mut stream, COMMAND_MUX).await?;
        let stream = Box::new(ChunkedStream::new(stream, codec));
        let codec = XudpCodec::new(self.dst.clone());
        Ok(FramedDatagram::new(stream, codec, "vmess"))
    }

    async fn handshake(
        &self,
        stream: &mut AnyStream,
        command: u8,
    ) -> io::Result<VmessCodec> {
        let idx = utils::rand_range(0..self.user.len());
        handshake(
            stream,
            &self.user[idx],
            &self.dst,
            &self.security,
            self.is_aead,
            command,
        )
        .await
    }
}
