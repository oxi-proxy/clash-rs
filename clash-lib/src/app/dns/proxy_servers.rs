use std::{
    collections::{HashMap, HashSet},
    sync::{PoisonError, RwLock},
};

use super::normalize_domain;

/// Host names of the proxy servers, by the provider that lists them, or `None`
/// for the proxies in the config.
#[derive(Default)]
pub struct ProxyServers(RwLock<HashMap<Option<String>, HashSet<String>>>);

impl ProxyServers {
    /// Replaces the names from `provider`. Returns whether they changed.
    pub fn set(&self, provider: Option<&str>, names: Vec<String>) -> bool {
        let names: HashSet<_> = names.iter().map(|x| normalize_domain(x)).collect();
        let mut servers = self.0.write().unwrap_or_else(PoisonError::into_inner);
        let old = servers.entry(provider.map(str::to_owned)).or_default();
        let changed = *old != names;
        *old = names;
        changed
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
