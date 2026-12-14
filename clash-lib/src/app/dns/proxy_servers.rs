use std::{
    collections::{HashMap, HashSet},
    sync::{Arc, PoisonError, RwLock},
};

use super::normalize_domain;
use crate::proxy::AnyOutboundHandler;

/// Host names of the proxy servers, by the provider that lists them, or `None`
/// for the proxies in the config. Providers load after the resolver is built,
/// and change later.
#[derive(Clone, Default)]
pub struct ProxyServers(Arc<RwLock<HashMap<Option<String>, HashSet<String>>>>);

impl ProxyServers {
    /// Replaces the names from `provider`.
    pub fn set<'a>(
        &self,
        provider: Option<&str>,
        proxies: impl IntoIterator<Item = &'a AnyOutboundHandler>,
    ) {
        let names = proxies
            .into_iter()
            .filter_map(|x| x.server_name())
            .map(normalize_domain)
            .collect();
        self.0
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(provider.map(str::to_owned), names);
    }

    pub fn contains(&self, host: &str) -> bool {
        let host = normalize_domain(host);
        self.0
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .values()
            .any(|names| names.contains(&host))
    }
}
