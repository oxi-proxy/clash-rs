use std::collections::{HashMap, VecDeque};

use crate::{Error, config::internal::proxy::OutboundGroupProtocol};

/// Load groups after their dependencies. Plain proxies are already registered.
pub(super) fn proxy_groups_dag_sort(
    groups: &[OutboundGroupProtocol],
) -> Result<Vec<&OutboundGroupProtocol>, Error> {
    let mut by_name = HashMap::with_capacity(groups.len());
    for (index, group) in groups.iter().enumerate() {
        if by_name.insert(group.name(), index).is_some() {
            return Err(Error::InvalidConfig(format!(
                "duplicate proxy group name: {}",
                group.name()
            )));
        }
    }

    let dependencies = |index: usize| {
        groups[index]
            .proxies()
            .into_iter()
            .flatten()
            .filter_map(|name| by_name.get(name.as_str()).copied())
    };
    let mut dependents = vec![Vec::new(); groups.len()];
    let mut pending = vec![0usize; groups.len()];
    let mut ready = VecDeque::new();
    for (index, count) in pending.iter_mut().enumerate() {
        for dependency in dependencies(index) {
            dependents[dependency].push(index);
            *count += 1;
        }
        if *count == 0 {
            ready.push_back(index);
        }
    }

    let mut ordered = Vec::with_capacity(groups.len());
    while let Some(index) = ready.pop_front() {
        ordered.push(&groups[index]);
        for &user in &dependents[index] {
            pending[user] -= 1;
            if pending[user] == 0 {
                ready.push_back(user);
            }
        }
    }
    if ordered.len() == groups.len() {
        return Ok(ordered);
    }

    // A group can depend on a cycle without being part of it. Prune unused
    // groups from the other end before reporting the remaining names.
    let mut dependent_count: Vec<_> = dependents.iter().map(Vec::len).collect();
    for (index, &count) in dependent_count.iter().enumerate() {
        if count == 0 {
            ready.push_back(index);
        }
    }
    while let Some(index) = ready.pop_front() {
        for dependency in dependencies(index) {
            dependent_count[dependency] -= 1;
            if dependent_count[dependency] == 0 {
                ready.push_back(dependency);
            }
        }
    }
    let looped_groups: Vec<_> = groups
        .iter()
        .enumerate()
        .filter(|(i, _)| pending[*i] > 0 && dependent_count[*i] > 0)
        .map(|(_, group)| group.name())
        .collect();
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

        let groups = [
            OutboundGroupProtocol::Relay(g1),
            OutboundGroupProtocol::UrlTest(g2),
            OutboundGroupProtocol::Fallback(g3),
            OutboundGroupProtocol::LoadBalance(g4),
            OutboundGroupProtocol::Smart(g5),
            OutboundGroupProtocol::Select(g6),
        ];

        let ordered = super::proxy_groups_dag_sort(&groups)?;
        assert_eq!(ordered.len(), groups.len());
        assert_eq!(ordered.last().map(|group| group.name()), Some("relay"));
        Ok(())
    }

    fn select(name: &str, proxies: &[&str]) -> OutboundGroupProtocol {
        OutboundGroupProtocol::Select(OutboundGroupSelect {
            name: name.into(),
            proxies: Some(proxies.iter().map(|&s| s.to_owned()).collect()),
            ..Default::default()
        })
    }

    #[test]
    fn shared_dependencies_are_loaded_once_in_profile_order() -> anyhow::Result<()> {
        let groups = [
            select("top", &["left", "right"]),
            select("right", &["shared"]),
            select("left", &["shared", "shared"]),
            select("shared", &["DIRECT"]),
        ];
        let ordered = super::proxy_groups_dag_sort(&groups)?;
        let names: Vec<_> = ordered.iter().map(|group| group.name()).collect();
        assert_eq!(names, ["shared", "right", "left", "top"]);
        Ok(())
    }

    #[test]
    fn duplicate_names_are_rejected() {
        let groups = [select("same", &["DIRECT"]), select("same", &["REJECT"])];
        assert!(matches!(
            super::proxy_groups_dag_sort(&groups),
            Err(crate::Error::InvalidConfig(msg)) if msg == "duplicate proxy group name: same"
        ));
    }

    #[test]
    fn cycle_error_excludes_dependencies_and_users() {
        let groups = [
            select("user", &["a"]),
            select("a", &["b", "leaf"]),
            select("b", &["a", "DIRECT"]),
            select("leaf", &["DIRECT"]),
        ];
        assert!(matches!(
            super::proxy_groups_dag_sort(&groups),
            Err(crate::Error::InvalidConfig(msg)) if msg == r#"loop detected in proxy groups: ["a", "b"]"#
        ));
    }
}
