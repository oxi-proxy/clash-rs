//! State management for smart proxy group
//!
//! This module provides centralized state management for the smart proxy
//! group, coordinating between different components like penalties,
//! statistics, and preferences.

use std::collections::HashMap;

use crate::common::utils::current_timestamp_secs;
use serde::{Deserialize, Serialize};

use super::{penalty::ProxyPenalty, stats::SiteStats};

/// Serializable data for smart state persistence
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct SmartStateData {
    /// Penalty tracking per proxy
    pub penalty: HashMap<String, ProxyPenalty>,
    /// Site-specific statistics per proxy
    pub site_stats: HashMap<String, HashMap<String, SiteStats>>,
}

/// Centralized state manager for smart proxy group
///
/// Coordinates all stateful components of the smart proxy group including
/// penalties and site statistics.
pub struct SmartState {
    /// Penalty tracking per proxy
    penalty: HashMap<String, ProxyPenalty>,
    /// Site-specific statistics per proxy
    pub site_stats: HashMap<String, HashMap<String, SiteStats>>, /* Proxy name -> Site -> Stats */
    /// Site -> the proxy that last connected to it
    last_used: HashMap<String, String>,
    /// Unix second of the last [`Self::decay_penalties_if_due`] run.
    last_decay_secs: Option<u64>,
    /// Whether there is something new to save.
    changed: bool,
}

impl SmartState {
    /// Create a new SmartState with default configuration
    ///
    /// # Returns
    /// New SmartState instance with default settings
    pub fn new() -> Self {
        Self {
            penalty: HashMap::new(),
            site_stats: HashMap::new(),
            last_used: HashMap::new(),
            last_decay_secs: None,
            changed: false,
        }
    }

    /// Create a new SmartState from imported data
    ///
    /// # Arguments
    /// * `data` - Optional `SmartStateData` to import
    ///
    /// # Returns
    /// New SmartState instance initialized from data or defaults
    pub fn new_with_imported_data(data: Option<SmartStateData>) -> Self {
        if let Some(imported_data) = data {
            Self {
                penalty: imported_data.penalty,
                site_stats: imported_data.site_stats,
                last_used: HashMap::new(),
                last_decay_secs: None,
                changed: false,
            }
        } else {
            Self::new() // Use default constructor
        }
    }

    /// Get or create penalty tracker for a proxy
    ///
    /// # Arguments
    /// * `proxy_name` - Name of the proxy
    ///
    /// # Returns
    /// Mutable reference to the proxy's penalty tracker
    pub fn get_penalty_mut(&mut self, proxy_name: &str) -> &mut ProxyPenalty {
        self.penalty.entry(proxy_name.to_string()).or_default()
    }

    /// Get penalty tracker for a proxy (read-only)
    ///
    /// # Arguments
    /// * `proxy_name` - Name of the proxy
    ///
    /// # Returns
    /// Reference to the proxy's penalty tracker, or None if not found
    pub fn get_penalty(&self, proxy_name: &str) -> Option<&ProxyPenalty> {
        self.penalty.get(proxy_name)
    }

    /// Get or create site statistics for a proxy-site combination
    ///
    /// # Arguments
    /// * `proxy_name` - Name of the proxy
    /// * `site` - Site identifier (hostname or IP)
    ///
    /// # Returns
    /// Mutable reference to the site statistics
    pub fn get_site_stats_mut(
        &mut self,
        proxy_name: &str,
        site: &str,
    ) -> &mut SiteStats {
        self.site_stats
            .entry(proxy_name.to_string())
            .or_default()
            .entry(site.to_string())
            .or_default()
    }

    /// Get site statistics for a proxy-site combination (read-only)
    ///
    /// # Arguments
    /// * `proxy_name` - Name of the proxy
    /// * `site` - Site identifier (hostname or IP)
    ///
    /// # Returns
    /// Reference to site statistics, or None if not found
    pub fn get_site_stats(
        &self,
        proxy_name: &str,
        site: &str,
    ) -> Option<&SiteStats> {
        self.site_stats
            .get(proxy_name)
            .and_then(|sites| sites.get(site))
    }

    /// The proxy that last connected to `site`, unless it failed since
    pub fn last_used_for(&self, site: &str) -> Option<&str> {
        self.last_used.get(site).map(String::as_str)
    }

    /// Stop preferring `proxy_name` for `site`
    pub fn forget_last_used(&mut self, proxy_name: &str, site: &str) {
        if self.last_used_for(site) == Some(proxy_name) {
            self.last_used.remove(site);
        }
    }

    /// Record a connection result for penalty and statistics tracking
    ///
    /// # Arguments
    /// * `proxy_name` - Name of the proxy used
    /// * `site` - Site that was accessed
    /// * `dest_ip` - Optional destination IP address
    /// * `delay` - Connection delay in milliseconds
    /// * `success` - Whether the connection was successful
    pub fn record_connection_result(
        &mut self,
        proxy_name: &str,
        site: &str,
        dest_ip: Option<&str>,
        delay: f64,
        success: bool,
    ) {
        self.changed = true;
        // Update penalty
        let penalty = self.get_penalty_mut(proxy_name);
        if success {
            penalty.reward();
            self.last_used
                .insert(site.to_owned(), proxy_name.to_owned());
        } else {
            penalty.add_penalty();
            self.forget_last_used(proxy_name, site);
        }

        // Update site statistics
        let site_stats = self.get_site_stats_mut(proxy_name, site);
        site_stats.add_result(delay, success);

        // Update IP statistics, unless the site is that IP
        if let Some(ip) = dest_ip.filter(|ip| *ip != site) {
            let ip_stats = self.get_site_stats_mut(proxy_name, ip);
            ip_stats.add_result(delay, success);
        }
    }

    /// Decays penalties, at most once per whole Unix second. Decay counts
    /// whole seconds, so a second run within one changes nothing.
    pub fn decay_penalties_if_due(&mut self) {
        self.decay_penalties_if_due_at(current_timestamp_secs());
    }

    fn decay_penalties_if_due_at(&mut self, now: u64) {
        if self.last_decay_secs == Some(now) {
            return;
        }
        self.last_decay_secs = Some(now);
        let negligible_threshold = 0.01;
        self.penalty.retain(|_, penalty| {
            penalty.decay();
            let keep = penalty.value() > negligible_threshold;
            self.changed |= !keep;
            keep
        });
    }

    /// Removes outdated statistics and site preferences.
    fn remove_stale(&mut self) {
        self.site_stats.retain(|_proxy, sites| {
            sites.retain(|_, site_stat| {
                let stale = site_stat.is_stale();
                self.changed |= stale;
                !stale
            });
            !sites.is_empty() // Remove proxy entry if no sites left
        });
        self.last_used.retain(|site, proxy| {
            self.site_stats
                .get(proxy)
                .is_some_and(|sites| sites.contains_key(site))
        });
    }

    /// Cleans up, and returns the state to save if it changed since the last
    /// call.
    pub fn export_changes(&mut self) -> Option<SmartStateData> {
        self.remove_stale();
        self.decay_penalties_if_due();
        std::mem::take(&mut self.changed).then(|| SmartStateData {
            penalty: self.penalty.clone(),
            site_stats: self.site_stats.clone(),
        })
    }
}

impl Default for SmartState {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_smart_state_creation() {
        let state = SmartState::new();
        assert!(state.penalty.is_empty());
        assert!(state.site_stats.is_empty());
    }

    #[test]
    fn penalties_decay_at_most_once_per_second() {
        let mut state = SmartState::new();
        // A zero penalty is negligible, so it is dropped.
        state.get_penalty_mut("a");
        state.decay_penalties_if_due_at(100);
        assert!(state.get_penalty("a").is_none());

        state.get_penalty_mut("b");
        state.decay_penalties_if_due_at(100);
        assert!(state.get_penalty("b").is_some());

        state.decay_penalties_if_due_at(101);
        assert!(state.get_penalty("b").is_none());
    }

    /// A pick in a new whole second must decay penalties even if the last
    /// cleanup was under a second ago, or a following `add_penalty` resets
    /// the timestamp and the decay is lost.
    #[test]
    fn penalties_decay_after_a_second_boundary() {
        let mut state = SmartState::new();
        let now = current_timestamp_secs();
        state.penalty.insert(
            "p".into(),
            serde_json::from_value(
                serde_json::json!({"value": 10.0, "last_update_secs": now - 1}),
            )
            .unwrap(),
        );
        // The previous cleanup ran in the previous second, possibly just
        // before the boundary.
        state.last_decay_secs = Some(now - 1);
        state.decay_penalties_if_due();
        let decayed = state.get_penalty("p").unwrap().value();
        assert!(decayed < 10.0, "decay skipped: {decayed}");
        state.get_penalty_mut("p").add_penalty();
        assert!(state.get_penalty("p").unwrap().value() < 21.0);
    }

    #[test]
    fn test_penalty_tracking() {
        let mut state = SmartState::new();

        // Record a failure
        state.record_connection_result("proxy1", "example.com", None, 1000.0, false);

        let penalty = state.get_penalty("proxy1");
        assert!(penalty.is_some());
        assert!(penalty.unwrap().value() > 0.0);
    }

    #[test]
    fn only_changes_are_saved() {
        assert!(SmartState::new().export_changes().is_none());

        let mut state = SmartState::new();
        state.record_connection_result("p", "1.1.1.1", Some("1.1.1.1"), 9.0, true);
        let samples = state
            .export_changes()
            .map(|saved| saved.site_stats["p"]["1.1.1.1"].success_history.len());
        assert_eq!(samples, Some(1));
        assert!(state.export_changes().is_none());

        for stats in state.site_stats.values_mut().flat_map(HashMap::values_mut) {
            stats.last_attempt_secs = 0;
        }
        let saved = state.export_changes();
        assert!(saved.is_some_and(|saved| saved.site_stats.is_empty()));
    }
}
