use std::collections::HashSet;
use tracing::warn;

use crate::config::listener::InboundOpts;

pub(super) fn convert(raw: Option<Vec<InboundOpts>>) -> HashSet<InboundOpts> {
    let mut listeners = HashSet::new();
    for inbound in raw.unwrap_or_default() {
        if listeners.contains(&inbound) {
            warn!("Duplicate inbound listener found: {:?}", inbound);
            continue;
        }
        listeners.insert(inbound);
    }
    listeners
}
