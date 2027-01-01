use clash_lib::bench::RuntimeFixture;
use divan::{Bencher, black_box};
use tokio::runtime::{Builder, Runtime};

pub(super) fn runtime() -> Runtime {
    crate::ok_or_fail(
        Builder::new_current_thread().enable_all().build(),
        "create runtime",
    )
}

#[divan::bench]
fn shared_providers(bencher: Bencher) {
    let runtime = runtime();
    let mut yaml = String::from("proxies:\n");
    let mut names = Vec::new();
    for i in 0..64 {
        names.push(format!("p{i}"));
        yaml.push_str(&format!(
            "  - {{name: p{i}, type: socks5, server: 127.0.0.1, port: 1080}}\n"
        ));
    }
    yaml.push_str("proxy-groups:\n");
    for i in 0..8 {
        yaml.push_str(&format!(
            "  - {{name: group{i}, type: select, proxies: [{}]}}\n",
            names.join(",")
        ));
    }
    let fixture = crate::ok_or_fail(
        runtime.block_on(RuntimeFixture::new(yaml)),
        "build providers",
    );
    let _guard = runtime.enter();
    let get = || futures::executor::block_on(fixture.providers());
    let response = get();
    assert!(response.status().is_success());
    let body = crate::ok_or_fail(
        futures::executor::block_on(axum::body::to_bytes(
            response.into_body(),
            usize::MAX,
        )),
        "read providers",
    );
    let json: serde_json::Value =
        crate::ok_or_fail(serde_json::from_slice(&body), "decode providers");
    assert!(json["providers"].as_object().is_some_and(|p| {
        p.values()
            .filter(|v| v["proxies"].as_array().is_some_and(|a| a.len() == 64))
            .count()
            >= 8
    }));
    bencher.bench_local(|| black_box(get()));
}

#[divan::bench(args = [false, true], sample_size = 1)]
fn udp_dispatch(bencher: Bencher, warm: bool) {
    let runtime = runtime();
    let fixture = crate::ok_or_fail(
        runtime.block_on(RuntimeFixture::new("mode: direct".into())),
        "build dispatcher",
    );
    let _guard = runtime.enter();
    bencher
        .with_inputs(|| {
            runtime.block_on(tokio::task::yield_now());
            fixture.udp_dispatch(warm)
        })
        .bench_local_refs(|dispatch| dispatch());
}
