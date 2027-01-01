#![cfg(test)]

use clash_lib::{
    Config, EventCollector, LogEvent, LogLevel, Options, setup_logging,
};
use http::{Method, StatusCode};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use std::{net::TcpListener, process::Command, time::Duration};
use tokio::sync::broadcast;
use tokio_test::assert_ok;

mod common;

async fn request(
    url: &str,
    method: Method,
    body: Value,
    status: StatusCode,
) -> bytes::Bytes {
    let req = assert_ok!(
        http::Request::builder()
            .uri(url)
            .method(method)
            .header(http::header::CONTENT_TYPE, "application/json")
            .body(body.to_string())
    );
    let res =
        assert_ok!(common::send_http_request(assert_ok!(url.parse()), req).await);
    assert_eq!(res.status(), status);
    assert_ok!(res.into_body().collect().await).to_bytes()
}

async fn check_level(
    url: &str,
    proxy: &reqwest::Client,
    events: &broadcast::Sender<LogEvent>,
    expected: &str,
) -> Value {
    let mut rx = events.subscribe();
    let response = assert_ok!(proxy.get(url).send().await);
    assert_eq!(response.status(), StatusCode::OK);
    let body = assert_ok!(response.bytes().await);
    let config: Value = assert_ok!(serde_json::from_slice(&body));
    assert_eq!(config["log-level"], expected);

    tracing::info!(target: "clash_lib", "info probe");
    let mut debug_seen = false;
    loop {
        match assert_ok!(rx.try_recv()).msg.as_str() {
            msg if msg.starts_with("dispatching ") => debug_seen = true,
            "info probe" => break,
            _ => {}
        }
    }
    assert_eq!(
        debug_seen,
        expected == "debug",
        "dispatcher debug event at {expected}"
    );
    config
}

#[test]
fn config_api_overrides_dispatch_stream_span() -> anyhow::Result<()> {
    let test_binary = std::env::current_exe()?;
    // Under cross, the child binary needs the same runner as the test harness.
    let runner = std::env::var("CROSS_TARGET_RUNNER").unwrap_or_default();
    let mut args = runner.split_ascii_whitespace();
    let mut child = if let Some(program) = args.next() {
        let mut command = Command::new(program);
        command.args(args).arg(&test_binary);
        command
    } else {
        Command::new(&test_binary)
    };
    let status = child
        .args(["--exact", "config_api_updates_running_log_filter"])
        // A broken exporter must not disable ordinary log events.
        .env("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", "invalid endpoint")
        .env("RUST_LOG", "warn,[dispatch_stream]=trace")
        .status()?;
    assert!(status.success(), "log level test exited with {status}");

    Ok(())
}

// Use a separate integration test executable because the subscriber is
// process-wide.
#[tokio::test]
async fn config_api_updates_running_log_filter() -> anyhow::Result<()> {
    use anyhow::Context as _;

    let cwd = tempfile::tempdir()?;
    let path = cwd.path().join("config.yaml");
    let proxy_listener = TcpListener::bind(("127.0.0.1", 0))?;
    let proxy_port = proxy_listener.local_addr()?.port();
    let port = TcpListener::bind(("127.0.0.1", 0))?.local_addr()?.port();
    let config = format!(
        "external-controller: 127.0.0.1:{port}\nbind-address: \
         127.0.0.1\nsocks-port: {proxy_port}\nlog-level: info\n"
    );
    std::fs::write(&path, &config)?;

    let (events, _) = broadcast::channel(256);
    setup_logging(
        LogLevel::Info,
        EventCollector::new(vec![events.clone()]),
        cwd.path().to_str().context("path is not UTF-8")?,
        None,
    );
    drop(proxy_listener);
    let _clash = common::ClashInstance::start(
        Options {
            config: Config::File(path.to_str().context("path is not UTF-8")?.into()),
            cwd: Some(cwd.path().to_str().context("path is not UTF-8")?.into()),
            rt: None,
            log_file: None,
            config_path: None,
        },
        vec![port, proxy_port],
    )?;
    let url = format!("http://127.0.0.1:{port}/configs");
    let proxy = reqwest::Client::builder()
        .proxy(reqwest::Proxy::all(format!(
            "socks5h://127.0.0.1:{proxy_port}"
        ))?)
        .pool_max_idle_per_host(0)
        .timeout(Duration::from_secs(5))
        .build()?;

    // Set a known baseline even when the test runner provides RUST_LOG.
    request(
        &url,
        Method::PATCH,
        json!({"log-level":"info", "mode":"global"}),
        StatusCode::ACCEPTED,
    )
    .await;
    assert_eq!(
        check_level(&url, &proxy, &events, "info").await["mode"],
        "global"
    );

    std::fs::write(&path, config.replace("log-level: info", "log-level: debug"))?;
    request(
        &url,
        Method::PUT,
        json!({"path":""}),
        StatusCode::NO_CONTENT,
    )
    .await;
    common::wait_port_ready(proxy_port)?;
    check_level(&url, &proxy, &events, "debug").await;

    #[cfg(feature = "tun")]
    {
        let invalid =
            format!("{config}tun: {{enable: true, device: 'unsupported://test'}}\n");
        let response = request(
            &url,
            Method::PUT,
            json!({"payload": invalid}),
            StatusCode::INTERNAL_SERVER_ERROR,
        )
        .await;
        let error: Value = serde_json::from_slice(&response)?;
        assert!(
            error["message"]
                .as_str()
                .context("expected a string")?
                .contains("invalid device id")
        );
        check_level(&url, &proxy, &events, "debug").await;
    }

    // The YAML parses, but the missing MMDB has no usable download URL.
    let invalid =
        format!("{config}mmdb: missing.mmdb\nmmdb-download-url: 'not a URI'\n");
    let response = request(
        &url,
        Method::PUT,
        json!({"payload": invalid}),
        StatusCode::INTERNAL_SERVER_ERROR,
    )
    .await;
    let error: Value = serde_json::from_slice(&response)?;
    assert!(
        error["message"]
            .as_str()
            .context("expected a string")?
            .contains("mmdb download failed")
    );
    check_level(&url, &proxy, &events, "debug").await;

    request(
        &url,
        Method::PATCH,
        json!({"log-level":"info"}),
        StatusCode::ACCEPTED,
    )
    .await;
    check_level(&url, &proxy, &events, "info").await;

    Ok(())
}
