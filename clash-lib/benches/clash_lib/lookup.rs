use clash_lib::bench::{StringTrie, domain_rules};
use divan::{Bencher, black_box};
use std::sync::Arc;

const HIT: &str = "www.site999.example";

#[divan::bench(args = ["www.site999.example", "absent.example"])]
fn trie(bencher: Bencher, domain: &str) {
    let mut trie = StringTrie::new();
    for i in 0..1024 {
        assert!(trie.insert(&format!("+.site{i}.example"), Arc::new(i)));
    }
    assert_eq!(trie.search(domain).is_some(), domain == HIT);
    bencher.bench(|| black_box(trie.search(black_box(domain))));
}

#[divan::bench(args = ["www.site999.example", "absent.example"])]
fn rule_set(bencher: Bencher, domain: &str) {
    let runtime = crate::runtime::runtime();
    let matches =
        crate::ok_or_fail(runtime.block_on(domain_rules()), "build domain provider");
    assert_eq!(matches(domain), domain == HIT);
    bencher.bench_local(|| black_box(matches(black_box(domain))));
}
