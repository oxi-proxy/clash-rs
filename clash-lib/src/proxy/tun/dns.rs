use crate::{app::dns::ThreadSafeDNSResolver, proxy::dns_hijack::exchange};
use std::io;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub(super) const MAX_TCP_SESSIONS: usize = 256;

pub(super) async fn serve_tcp(
    mut stream: impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    resolver: &ThreadSafeDNSResolver,
) -> io::Result<()> {
    loop {
        tokio::time::timeout(watfaq_dns::DEFAULT_DNS_SERVER_TIMEOUT, async {
            let len = stream.read_u16().await?;
            let mut query = vec![0; usize::from(len)];
            stream.read_exact(&mut query).await?;
            let response = exchange(resolver, &query).await?;
            stream
                .write_u16(u16::try_from(response.len()).map_err(io::Error::other)?)
                .await?;
            stream.write_all(&response).await?;
            stream.flush().await
        })
        .await??;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::dns::{MockClashResolver, SystemResolver};
    use hickory_proto::{
        op::{Message, OpCode, Query, ResponseCode},
        rr::{Name, RecordType},
    };
    use std::sync::Arc;

    #[tokio::test]
    async fn tcp_dns_exchanges_multiple_frames_on_one_stream() -> anyhow::Result<()>
    {
        let mut resolver = MockClashResolver::new();
        resolver.expect_local_response().return_const(None);
        resolver.expect_exchange().times(2).returning(|query| {
            let mut reply = Message::response(0, OpCode::Query);
            reply.add_queries(query.queries.clone());
            Ok(reply)
        });
        check_frames(Arc::new(resolver), ResponseCode::NoError).await
    }

    #[tokio::test]
    async fn tcp_dns_keeps_the_stream_open_after_servfail() -> anyhow::Result<()> {
        check_frames(
            Arc::new(SystemResolver::new(false)?),
            ResponseCode::ServFail,
        )
        .await
    }

    async fn check_frames(
        resolver: ThreadSafeDNSResolver,
        expected: ResponseCode,
    ) -> anyhow::Result<()> {
        let (mut client, server) = tokio::io::duplex(128);
        let exchange_frames = async {
            for id in [42, 43] {
                let mut query = Message::query();
                query.metadata.id = id;
                query.add_query(Query::query(
                    Name::from_ascii("example.test.")?,
                    RecordType::TXT,
                ));
                let wire = query.to_vec()?;
                client.write_u16(wire.len().try_into()?).await?;
                client.write_all(&wire).await?;
                let mut response = vec![0; client.read_u16().await?.into()];
                client.read_exact(&mut response).await?;
                let response = Message::from_vec(&response)?;
                assert_eq!(response.metadata.id, id);
                assert_eq!(response.metadata.response_code, expected);
                assert_eq!(response.queries, query.queries);
            }
            client.shutdown().await?;
            anyhow::Ok(())
        };
        let (result, frames) =
            tokio::join!(serve_tcp(server, &resolver), exchange_frames);
        frames?;
        assert!(
            matches!(result, Err(e) if e.kind() == io::ErrorKind::UnexpectedEof)
        );
        Ok(())
    }
}
