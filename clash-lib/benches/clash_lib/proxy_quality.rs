//! Proxy quality ring-buffer lookups and history snapshots at full capacity.

use std::sync::LazyLock;

use clash_lib::bench::ProxyQualityBench;
use divan::{Bencher, black_box};

static QUALITY: LazyLock<ProxyQualityBench> = LazyLock::new(ProxyQualityBench::full);

#[divan::bench]
fn record_first_response_oldest(bencher: Bencher) {
    let quality = &*QUALITY;
    bencher.bench(|| quality.record_first_response(1));
}

#[divan::bench]
fn history(bencher: Bencher) {
    let quality = &*QUALITY;
    assert_eq!(quality.history_len(), quality.sample_capacity());
    bencher.bench(|| black_box(quality.history_len()));
}

#[divan::bench]
fn record_at_capacity(bencher: Bencher) {
    let quality = ProxyQualityBench::full();
    let mut id = quality.sample_capacity() as u128;
    bencher.bench_local(|| {
        id += 1;
        quality.record(id);
    });
}

#[divan::bench]
fn record_first_response_newest(bencher: Bencher) {
    let quality = &*QUALITY;
    let id = quality.sample_capacity() as u128;
    bencher.bench(|| quality.record_first_response(id));
}

#[divan::bench]
fn record_first_response_missing(bencher: Bencher) {
    let quality = &*QUALITY;
    bencher.bench(|| quality.record_first_response(0));
}
