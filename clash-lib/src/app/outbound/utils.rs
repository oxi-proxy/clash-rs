use std::collections::{HashMap, VecDeque};

use crate::{Error, config::internal::proxy::OutboundGroupProtocol};

pub fn proxy_groups_dag_sort(
    groups: &mut [OutboundGroupProtocol],
) -> Result<(), Error> {
    #[derive(Default)]
    struct Node {
        proto: Option<OutboundGroupProtocol>,
        incoming: usize,
        outgoing: usize,
    }

    let mut graph = HashMap::<String, Node>::new();
    for group in groups.iter() {
        let name = group.name();
        let node = graph.entry(name.to_owned()).or_default();
        if node.proto.replace(group.clone()).is_some() {
            return Err(Error::InvalidConfig(format!(
                "duplicate proxy group name: {name}"
            )));
        }
        if let Some(proxies) = group.proxies() {
            for proxy in proxies {
                graph.entry(proxy.clone()).or_default().incoming += 1;
            }
        }
    }

    // Fill from the end so each dependency precedes its users.
    let mut queue: VecDeque<_> = graph
        .iter()
        .filter(|(_, node)| node.incoming == 0)
        .map(|(name, _)| name.clone())
        .collect();
    let mut output = groups.iter_mut().rev();
    while let Some(name) = queue.pop_front() {
        let Some(group) = graph.remove(&name).and_then(|node| node.proto) else {
            continue;
        };
        if let Some(proxies) = group.proxies() {
            for proxy in proxies {
                if let Some(node) = graph.get_mut(proxy) {
                    node.incoming -= 1;
                    if node.incoming == 0 {
                        queue.push_back(proxy.clone());
                    }
                }
            }
        }
        if let Some(slot) = output.next() {
            *slot = group;
        }
    }
    if graph.is_empty() {
        return Ok(());
    }

    // Prune leaves too, so the error excludes dependencies outside the loop.
    let mut parents = HashMap::<String, Vec<String>>::new();
    for (name, node) in &mut graph {
        if let Some(proxies) = node.proto.as_ref().and_then(|group| group.proxies())
        {
            node.outgoing = proxies.len();
            for proxy in proxies {
                parents.entry(proxy.clone()).or_default().push(name.clone());
            }
        }
        if node.outgoing == 0 {
            queue.push_back(name.clone());
        }
    }
    while let Some(name) = queue.pop_front() {
        graph.remove(&name);
        for parent in parents.remove(&name).unwrap_or_default() {
            if let Some(node) = graph.get_mut(&parent) {
                node.outgoing -= 1;
                if node.outgoing == 0 {
                    queue.push_back(parent);
                }
            }
        }
    }
    let looped_groups: Vec<_> = graph.into_keys().collect();

    Err(Error::InvalidConfig(format!(
        "loop detected in proxy groups: {looped_groups:?}"
    )))
}

#[cfg(test)]
mod tests {
    use crate::config::internal::proxy::{
        OutboundGroupFallback, OutboundGroupLoadBalance, OutboundGroupProtocol,
        OutboundGroupRelay, OutboundGroupSelect, OutboundGroupSmart,
        OutboundGroupUrlTest,
    };

    #[test]
    fn test_proxy_groups_dag_sort_ok() -> anyhow::Result<()> {
        use anyhow::Context as _;

        let g1 = OutboundGroupRelay {
            name: "relay".to_owned(),
            proxies: Some(vec![
                "ss".to_owned(),
                "auto".to_owned(),
                "fallback-auto".to_owned(),
                "load-balance".to_owned(),
                "smart".to_owned(),
                "select".to_owned(),
                "DIRECT".to_owned(),
            ]),
            ..Default::default()
        };
        let g2 = OutboundGroupUrlTest {
            name: "auto".to_owned(),
            proxies: Some(vec!["ss".to_owned(), "DIRECT".to_owned()]),
            ..Default::default()
        };
        let g3 = OutboundGroupFallback {
            name: "fallback-auto".to_owned(),
            proxies: Some(vec!["ss".to_owned(), "DIRECT".to_owned()]),
            ..Default::default()
        };
        let g4 = OutboundGroupLoadBalance {
            name: "load-balance".to_owned(),
            proxies: Some(vec!["ss".to_owned(), "DIRECT".to_owned()]),
            ..Default::default()
        };
        let g5 = OutboundGroupSmart {
            name: "smart".to_owned(),
            proxies: Some(vec!["ss".to_owned(), "DIRECT".to_owned()]),
            ..Default::default()
        };
        let g6 = OutboundGroupSelect {
            name: "select".to_owned(),
            proxies: Some(vec![
                "ss".to_owned(),
                "DIRECT".to_owned(),
                "REJECT".to_owned(),
            ]),
            ..Default::default()
        };

        let mut groups = vec![
            OutboundGroupProtocol::Relay(g1),
            OutboundGroupProtocol::UrlTest(g2),
            OutboundGroupProtocol::Fallback(g3),
            OutboundGroupProtocol::LoadBalance(g4),
            OutboundGroupProtocol::Smart(g5),
            OutboundGroupProtocol::Select(g6),
        ];

        super::proxy_groups_dag_sort(&mut groups)?;

        assert_eq!(
            groups.last().context("expected a nonempty list")?.name(),
            "relay"
        );

        Ok(())
    }

    #[test]
    fn test_proxy_groups_dag_sort_cycle() {
        let g1 = OutboundGroupRelay {
            name: "relay".to_owned(),
            proxies: Some(vec![
                "ss".to_owned(),
                "auto".to_owned(),
                "fallback-auto".to_owned(),
            ]),
            ..Default::default()
        };
        let g2 = OutboundGroupUrlTest {
            name: "auto".to_owned(),
            proxies: Some(vec![
                "ss".to_owned(),
                "DIRECT".to_owned(),
                "cycle".to_owned(),
            ]),
            ..Default::default()
        };
        let g3 = OutboundGroupFallback {
            name: "cycle".to_owned(),
            proxies: Some(vec![
                "ss".to_owned(),
                "DIRECT".to_owned(),
                "relay".to_owned(),
            ]),
            ..Default::default()
        };

        let mut groups = vec![
            OutboundGroupProtocol::Relay(g1),
            OutboundGroupProtocol::UrlTest(g2),
            OutboundGroupProtocol::Fallback(g3),
        ];

        let e = tokio_test::assert_err!(super::proxy_groups_dag_sort(&mut groups));
        assert!(e.to_string().contains("loop detected in proxy groups"));
    }
}
