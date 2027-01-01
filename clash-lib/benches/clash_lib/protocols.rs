use clash_lib::bench;
use divan::{Bencher, black_box};

#[divan::bench(args = [64, 1500, 16384])]
fn grpc_encode(bencher: Bencher, size: usize) {
    let data = vec![42; size];
    assert!(bench::grpc_encode(&data).ends_with(&data));
    bencher.bench(|| bench::grpc_encode(black_box(&data)));
}

#[divan::bench(args = [false, true])]
fn tls_client(bencher: Bencher, shared: bool) {
    clash_lib::setup_default_crypto_provider();
    let build = || {
        crate::ok_or_fail(
            bench::TlsClient::new(bench::TLSOptions::default()),
            "build TLS client",
        )
    };
    let _live_client = shared.then(build);
    bencher.bench(|| drop(black_box(build())));
}

#[divan::bench(args = [64, 1200])]
fn salamander(bencher: Bencher, size: usize) {
    let transform = bench::salamander();
    let mut data = vec![42; size];
    transform(&mut data);
    assert_ne!(data, vec![42; size]);
    transform(&mut data);
    assert_eq!(data, vec![42; size]);
    bencher.bench_local(|| transform(black_box(&mut data)));
}

#[divan::bench]
fn anytls_padding(bencher: Bencher) {
    drop(bench::anytls_padding());
    bencher.bench(bench::anytls_padding);
}

#[divan::bench]
fn shadowsocks_config(bencher: Bencher) {
    let config = bench::shadowsocks_config();
    crate::ok_or_fail(config(), "warm up Shadowsocks");
    bencher.bench_local(|| crate::ok_or_fail(config(), "get Shadowsocks config"));
}

#[divan::bench]
fn trojan_handshake(bencher: Bencher) {
    let write = bench::trojan_handshake();
    bencher.bench_local(|| crate::ok_or_fail(write(), "write Trojan header"));
}

#[divan::bench(args = [1500, 16384], sample_size = 1)]
fn grpc_continuation(bencher: Bencher, size: usize) {
    use tokio::io::AsyncReadExt;
    let runtime = crate::runtime::runtime();
    let mut buf = vec![0; size];
    let setup = || {
        crate::ok_or_fail(
            runtime.block_on(bench::grpc_continuation(size)),
            "prepare gRPC stream",
        )
    };
    let mut stream = setup();
    crate::ok_or_fail(
        runtime.block_on(stream.read_exact(&mut buf)),
        "validate gRPC payload",
    );
    assert_eq!(buf, vec![42; size]);
    bencher.with_inputs(setup).bench_local_refs(|stream| {
        crate::ok_or_fail(
            runtime.block_on(stream.read_exact(black_box(&mut buf))),
            "read gRPC payload",
        )
    });
}
