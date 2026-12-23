use std::{io, sync::Arc};

use async_trait::async_trait;

use crate::{
    app::dns::ThreadSafeDNSResolver,
    proxy::{
        AnyOutboundHandler, ConnectedDatagram, ConnectedStream, ConnectorType,
        DialWithConnector, OutboundHandler, OutboundType, PlainProxyAPIResponse,
        group::GroupProxyAPIResponse, utils::RemoteConnector,
    },
    session::Session,
};

/// A proxy loaded by a proxy provider, which statistics tell apart from
/// same-named proxies of other providers.
#[derive(Debug)]
pub struct ProviderProxy {
    inner: AnyOutboundHandler,
    provider: String,
}

impl ProviderProxy {
    pub fn wrap(inner: AnyOutboundHandler, provider: &str) -> AnyOutboundHandler {
        Arc::new(Self {
            inner,
            provider: provider.to_owned(),
        })
    }
}

#[async_trait]
impl DialWithConnector for ProviderProxy {
    fn support_dialer(&self) -> Option<&str> {
        self.inner.support_dialer()
    }

    async fn register_connector(&self, connector: Arc<dyn RemoteConnector>) {
        self.inner.register_connector(connector).await
    }
}

#[async_trait]
impl OutboundHandler for ProviderProxy {
    fn name(&self) -> &str {
        self.inner.name()
    }

    fn provider(&self) -> Option<&str> {
        Some(&self.provider)
    }

    fn server_name(&self) -> Option<&str> {
        self.inner.server_name()
    }

    fn proto(&self) -> OutboundType {
        self.inner.proto()
    }

    async fn support_udp(&self) -> bool {
        self.inner.support_udp().await
    }

    fn single_udp_destination(&self) -> bool {
        self.inner.single_udp_destination()
    }

    async fn connect_stream(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
    ) -> io::Result<ConnectedStream> {
        Ok(self
            .inner
            .connect_stream(sess, resolver)
            .await?
            .loaded_by(self))
    }

    async fn connect_datagram(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
    ) -> io::Result<ConnectedDatagram> {
        Ok(self
            .inner
            .connect_datagram(sess, resolver)
            .await?
            .loaded_by(self))
    }

    async fn support_connector(&self) -> ConnectorType {
        self.inner.support_connector().await
    }

    async fn connect_stream_with_connector(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
        connector: &dyn RemoteConnector,
    ) -> io::Result<ConnectedStream> {
        Ok(self
            .inner
            .connect_stream_with_connector(sess, resolver, connector)
            .await?
            .loaded_by(self))
    }

    async fn connect_datagram_with_connector(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
        connector: &dyn RemoteConnector,
    ) -> io::Result<ConnectedDatagram> {
        Ok(self
            .inner
            .connect_datagram_with_connector(sess, resolver, connector)
            .await?
            .loaded_by(self))
    }

    fn try_as_group_handler(&self) -> Option<&dyn GroupProxyAPIResponse> {
        self.inner.try_as_group_handler()
    }

    fn try_as_plain_handler(&self) -> Option<&dyn PlainProxyAPIResponse> {
        self.inner.try_as_plain_handler()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        proxy::{
            Connected, mocks::MockDummyOutboundHandler,
            utils::test_utils::noop::NoopResolver,
        },
        session::ProxyRef,
    };

    #[tokio::test]
    async fn the_connection_names_the_provider() -> io::Result<()> {
        let mut inner = MockDummyOutboundHandler::new();
        inner.expect_name().return_const("hk".to_owned());
        inner.expect_proto().return_const(OutboundType::Shadowsocks);
        inner.expect_connect_stream().returning(|_, _| {
            let io = tokio_test::io::Builder::new().build();
            Ok(Connected::new(Box::new(io), "hk"))
        });
        let proxy = ProviderProxy::wrap(Arc::new(inner), "a");
        let connected = proxy
            .connect_stream(&Session::default(), Arc::new(NoopResolver))
            .await?;
        assert_eq!(
            connected.chain,
            [ProxyRef::new("hk", Some("a"), OutboundType::Shadowsocks)]
        );
        Ok(())
    }
}
