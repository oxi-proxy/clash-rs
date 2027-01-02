use std::collections::HashMap;

use super::domain_name::ascii_lowercase;

/// Finds the longest suffix of a domain, at label boundaries.
pub struct DomainSuffixMap<T>(HashMap<Box<str>, T>);

impl<T> Default for DomainSuffixMap<T> {
    fn default() -> Self {
        Self(HashMap::new())
    }
}

impl<T> DomainSuffixMap<T> {
    fn trim(domain: &str) -> &str {
        domain.trim().trim_matches('.')
    }

    pub fn insert(&mut self, domain: &str, val: T) {
        let key = ascii_lowercase(Self::trim(domain)).into_owned();
        self.0.insert(key.into(), val);
    }

    /// The value of the longest suffix of `domain`.
    pub fn search(&self, domain: &str) -> Option<&T> {
        let domain = ascii_lowercase(Self::trim(domain));
        let mut suffix = domain.as_ref();
        loop {
            if let Some(val) = self.0.get(suffix) {
                return Some(val);
            }
            suffix = suffix.split_once('.')?.1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn longest_suffix_wins() {
        let mut map = DomainSuffixMap::default();
        map.insert("google.com", "GOOGLE");
        map.insert("mail.google.com", "MAIL_GOOGLE");
        map.insert("github.com", "GITHUB");
        map.insert(".cn", "CN");

        // Exact match
        assert_eq!(map.search("google.com"), Some(&"GOOGLE"));
        assert_eq!(map.search("GOOGLE.COM"), Some(&"GOOGLE"));

        // Subdomain match
        assert_eq!(map.search("www.google.com"), Some(&"GOOGLE"));
        assert_eq!(map.search("sub.www.google.com"), Some(&"GOOGLE"));

        // Longest match (most specific)
        assert_eq!(map.search("mail.google.com"), Some(&"MAIL_GOOGLE"));
        assert_eq!(map.search("sub.mail.google.com"), Some(&"MAIL_GOOGLE"));

        // Different domain
        assert_eq!(map.search("github.com"), Some(&"GITHUB"));
        assert_eq!(map.search("api.github.com"), Some(&"GITHUB"));

        // TLD match
        assert_eq!(map.search("baidu.cn"), Some(&"CN"));
        assert_eq!(map.search("sub.baidu.cn"), Some(&"CN"));

        // Non-matches
        assert_eq!(map.search("fakegoogle.com"), None);
        assert_eq!(map.search("notgoogle.com"), None);
        assert_eq!(map.search("google.com.org"), None);
        assert_eq!(map.search("mygithub.com"), None);
        assert_eq!(map.search("example.com"), None);
        assert_eq!(map.search("com"), None);
        assert_eq!(map.search(""), None);
    }
}
