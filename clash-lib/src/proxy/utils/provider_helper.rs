use crate::app::remote_content_manager::providers::proxy_provider::ArcProxyProvider;

/// Whether a provider has no proxies, e.g. because its first load failed.
pub async fn any_provider_empty(providers: &[ArcProxyProvider]) -> bool {
    for provider in providers {
        if provider.proxies().await.is_empty() {
            return true;
        }
    }
    false
}
