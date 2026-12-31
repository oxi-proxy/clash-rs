//! GeoSite protobuf decoding, matcher compilation, and domain lookups.

use std::sync::LazyLock;

use clash_lib::bench::{GeositeData, GeositeMatcher, synthetic_geosite};
use divan::{Bencher, black_box};

const CATEGORY: &str = "C15";

struct GeositeFixture {
    bytes: Vec<u8>,
    data: GeositeData,
    matcher: GeositeMatcher,
}

fn build_fixture() -> clash_lib::Result<GeositeFixture> {
    let bytes = synthetic_geosite(16, 512);
    let data = GeositeData::decode_and_validate(&bytes)?;
    let matcher = data.build_matcher(CATEGORY)?;
    Ok(GeositeFixture {
        bytes,
        data,
        matcher,
    })
}

static FIXTURE: LazyLock<GeositeFixture> =
    LazyLock::new(|| crate::ok_or_fail(build_fixture(), "build geosite fixture"));

#[divan::bench]
fn decode_and_validate(bencher: Bencher) {
    let bytes = FIXTURE.bytes.as_slice();
    bencher.bench(|| {
        crate::ok_or_fail(
            GeositeData::decode_and_validate(black_box(bytes)),
            "decode synthetic geosite",
        )
    });
}

#[divan::bench]
fn build_matcher(bencher: Bencher) {
    let data = &FIXTURE.data;
    bencher.bench(|| {
        crate::ok_or_fail(
            data.build_matcher(black_box(CATEGORY)),
            "compile synthetic geosite category",
        )
    });
}

const CASES: &[(&str, &str, bool)] = &[
    ("suffix", "sub.host511.cat15.example", true),
    ("exact", "exact.cat15.example", true),
    ("plain", "my-keyword15-domain", true),
    ("regex", "regex15-42.example", true),
    ("miss", "unmatched.invalid", false),
];

fn lookup_case(case: &str) -> anyhow::Result<(&'static str, bool)> {
    let &(_, domain, expected) = CASES
        .iter()
        .find(|(name, ..)| *name == case)
        .ok_or_else(|| anyhow::anyhow!("unknown case {case}"))?;
    Ok((domain, expected))
}

#[divan::bench(args = ["suffix", "exact", "plain", "regex", "miss"])]
fn match_domain(bencher: Bencher, case: &str) {
    let matcher = &FIXTURE.matcher;
    let (domain, expected) =
        crate::ok_or_fail(lookup_case(case), "resolve geosite benchmark case");
    assert_eq!(matcher.apply(domain), expected);

    bencher.bench(|| black_box(matcher.apply(black_box(domain))));
}
