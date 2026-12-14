use std::fmt::Display;

use crate::{app::dns::unicode_domain, session};

use super::RuleMatcher;

#[derive(Clone)]
pub struct DomainKeyword {
    pub keyword: String,
    pub target: String,
}

impl Display for DomainKeyword {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} keyword {}", self.target, self.keyword)
    }
}

impl RuleMatcher for DomainKeyword {
    fn apply(&self, sess: &session::Session) -> bool {
        match &sess.destination {
            session::SocksAddr::Ip(_) => false,
            session::SocksAddr::Domain(domain, _) => {
                if !self.keyword.is_ascii() {
                    let keyword = unicode_domain(&self.keyword);
                    return !keyword.is_empty()
                        && unicode_domain(domain).contains(&keyword);
                }
                let k = self.keyword.as_bytes();
                k.is_empty()
                    || domain
                        .as_bytes()
                        .windows(k.len())
                        .any(|w| w.eq_ignore_ascii_case(k))
            }
        }
    }

    fn target(&self) -> &str {
        &self.target
    }

    fn payload(&self) -> String {
        self.keyword.to_owned()
    }

    fn type_name(&self) -> &str {
        "DomainKeyword"
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::{Session, SocksAddr};

    #[test]
    fn test_domain_keyword_case_insensitive() {
        let rule = DomainKeyword {
            keyword: "GooGle".to_string(),
            target: "PROXY".to_string(),
        };

        let sess_lower = Session {
            destination: SocksAddr::Domain("www.google.com".to_string(), 443),
            ..Default::default()
        };
        assert!(rule.apply(&sess_lower));

        let sess_upper = Session {
            destination: SocksAddr::Domain("WWW.GOOGLE.COM".to_string(), 443),
            ..Default::default()
        };
        assert!(rule.apply(&sess_upper));

        let sess_mixed = Session {
            destination: SocksAddr::Domain("news.GooGle.com.hk".to_string(), 443),
            ..Default::default()
        };
        assert!(rule.apply(&sess_mixed));

        let sess_other = Session {
            destination: SocksAddr::Domain("www.youtube.com".to_string(), 443),
            ..Default::default()
        };
        assert!(!rule.apply(&sess_other));
    }

    #[test]
    fn a_unicode_keyword_matches_inside_a_punycode_label() {
        for (keyword, domain, expected) in [
            ("B\u{dc}CHER", "xn--meinbcher-u9a.test", true),
            ("b\u{fc}cher", "buecher.test", false),
            ("\u{ad}", "example.test", false),
        ] {
            let rule = DomainKeyword {
                keyword: keyword.to_owned(),
                target: "PROXY".to_owned(),
            };
            let sess = Session {
                destination: SocksAddr::Domain(domain.to_owned(), 443),
                ..Default::default()
            };
            assert_eq!(rule.apply(&sess), expected, "{keyword:?}");
        }
    }
}
