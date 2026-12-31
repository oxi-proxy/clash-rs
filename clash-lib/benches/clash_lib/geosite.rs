//! GeoSite protobuf decoding, matcher compilation, and domain lookups.

use std::sync::LazyLock;

use clash_lib::bench::{GeositeData, GeositeMatcher, synthetic_geosite};
use divan::{Bencher, black_box};

const CATEGORY: &str = "C15";

static GEOSITE_BYTES: LazyLock<Vec<u8>> =
    LazyLock::new(|| synthetic_geosite(16, 512));

static GEOSITE_DATA: LazyLock<GeositeData> = LazyLock::new(|| {
    GeositeData::decode_and_validate(&GEOSITE_BYTES)
        .expect("synthetic geosite bytes are valid")
});

static MATCHER: LazyLock<GeositeMatcher> = LazyLock::new(|| {
    GEOSITE_DATA
        .build_matcher(CATEGORY)
        .expect("synthetic geosite category exists")
});

#[divan::bench]
fn decode_and_validate(bencher: Bencher) {
    let bytes = GEOSITE_BYTES.as_slice();
    bencher.bench(|| {
        GeositeData::decode_and_validate(black_box(bytes))
            .expect("synthetic geosite bytes are valid")
    });
}

#[divan::bench]
fn build_matcher(bencher: Bencher) {
    let data = &*GEOSITE_DATA;
    bencher.bench(|| {
        data.build_matcher(black_box(CATEGORY))
            .expect("synthetic geosite category exists")
    });
}

const CASES: &[(&str, &str, bool)] = &[
    ("suffix", "sub.host511.cat15.example", true),
    ("exact", "exact.cat15.example", true),
    ("plain", "my-keyword15-domain", true),
    ("regex", "regex15-42.example", true),
    ("miss", "unmatched.invalid", false),
];

#[divan::bench(args = ["suffix", "exact", "plain", "regex", "miss"])]
fn match_domain(bencher: Bencher, case: &str) {
    let matcher = &*MATCHER;
    let Some(&(_, domain, expected)) = CASES.iter().find(|(name, ..)| *name == case)
    else {
        panic!("unknown case {case}");
    };
    assert_eq!(matcher.apply(domain), expected);

    bencher.bench(|| black_box(matcher.apply(black_box(domain))));
}
